# encoding: UTF-8
# Uses the system Ruby, Apple's public libc APIs and Ruby's built-in SHA-256.
require 'digest'
require 'digest/sha2'
require 'fiddle'
require 'set'

class MacHashSweep
  MAX_ERRORS = 32
  MAX_HITS = 16
  # sys/mount.h, __DARWIN_STRUCT_STATFS64 on 64-bit Intel and Apple Silicon.
  STATFS_BYTES = 2168
  PSEUDO = %w[devfs autofs fdesc volfs synthfs procfs kernfs].freeze
  def initialize(indicator_path)
    @known = {}
    File.foreach(indicator_path,encoding: 'utf-8') do |raw|
      line=raw.chomp
      next if line.empty? || line.start_with?('#')
      m=/\A([0-9a-fA-F]{64})\t(.+)\z/.match(line)
      raise '공개 SHA-256 자료 형식을 확인하세요.' unless m
      @known[m[1].downcase]=m[2]
    end
    raise '공개 SHA-256 자료가 비어 있습니다.' if @known.empty?
    @visited=@candidates=@hashed=@hits=@errors=@skip=0
    @matches=[]
    @last=Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def safe(s)
    text=s.to_s.dup
    text.force_encoding(Encoding::UTF_8) if text.encoding==Encoding::BINARY
    text.encode(Encoding::UTF_8,invalid: :replace,undef: :replace).scrub.gsub(/[\p{Cc}\p{Cf}]/){|c| '\\u' + c.ord.to_s(16).rjust(4,'0')}
  end

  def issue(path,msg)
    @errors+=1
    warn "검사 미완료  #{safe(path)}  (#{safe(msg)})" if @errors<=MAX_ERRORS
    warn "오류 경로는 처음 #{MAX_ERRORS}건까지 표시합니다. 전체 건수는 집계합니다." if @errors==MAX_ERRORS+1
  end

  def setup_darwin
    lib=Fiddle::Handle::DEFAULT
    i=Fiddle::TYPE_INT
    ptr=Fiddle::TYPE_VOIDP
    policy=Fiddle::Function.new(lib['setiopolicy_np'],[i,i,i],i)
    # resource.h: disallow materialization of dataless content; do not trigger automounts.
    raise '클라우드 파일 자동 다운로드를 비활성화할 수 없어 검사를 중단합니다.' unless policy.call(3,0,1)==0
    raise '자동 마운트를 비활성화할 수 없어 검사를 중단합니다.' unless policy.call(5,0,1)==0
    getfs_symbol = RUBY_PLATFORM.match?(/arm64|aarch64/) ? 'getfsstat' : 'getfsstat$INODE64'
    @getfsstat=Fiddle::Function.new(lib[getfs_symbol],[ptr,i,i],i)
    @getattrlist=Fiddle::Function.new(lib['getattrlist'],[ptr,ptr,ptr,Fiddle::TYPE_SIZE_T,i],i)
    # struct attrlist { ushort bitmapcount,reserved; uint common,volume,dir,file,fork; }
    @attrs=[5,0,0x00040000,0,0,0,0].pack('S2L5')  # ATTR_CMN_FLAGS
  end

  def volumes
    3.times do
      n=@getfsstat.call(0,0,2) # MNT_NOWAIT
      raise '마운트 목록을 확인할 수 없습니다.' if n<=0 || n>65528
      slots=n+8
      buf=("\0".b)*(STATFS_BYTES*slots)
      count=@getfsstat.call(buf,buf.bytesize,2)
      raise '마운트 목록을 읽을 수 없습니다.' if count<0
      next if count==slots
      plan={}
      count.times do |index|
        row=buf.byteslice(index*STATFS_BYTES,STATFS_BYTES)
        flags=row.byteslice(64,4).unpack1('L')
        kind=row.byteslice(72,16).split("\0",2).first
        path=row.byteslice(88,1024).split("\0",2).first
        raise '마운트 위치를 판별할 수 없습니다.' unless path && path.start_with?('/')
        backup=path=='/Volumes/.timemachine' || path.start_with?('/Volumes/.timemachine/') || path=='/System/Volumes/Data/Volumes/.timemachine' || path.start_with?('/System/Volumes/Data/Volumes/.timemachine/')
        plan[path]=((flags & 0x1000)!=0 && !PSEUDO.include?(kind) && !backup)
      end
      return plan
    end
    raise '검사 중 마운트 목록이 변경되었습니다. 다시 실행하세요.'
  end

  def dataless?(path)
    flags="\0".b*8
    # FSOPT_NOFOLLOW: inspect the entry itself, without following a leaf link.
    r=@getattrlist.call(path,@attrs,flags,flags.bytesize,1)
    raise SystemCallError.new('getattrlist',Fiddle.last_error) if r!=0
    len,bits=flags.unpack('L2')
    raise IOError,'파일 상태를 확인할 수 없습니다.' if len!=8
    (bits & 0x40000000)!=0  # SF_DATALESS
  end

  def examine(path,st)
    named=path.downcase.end_with?('.gguf')
    return if !named && st.size<4
    # O_NOFOLLOW_ANY + O_NONBLOCK. fstat also verifies the identity of the actual handle.
    File.open(path,File::RDONLY|File::NONBLOCK|0x20000000) do |f|
      f.binmode
      opened=f.stat
      raise IOError,'읽을 파일이 바뀌었습니다.' unless opened.file? && opened.ino==st.ino && opened.dev==st.dev
      unless named
        sig=f.read(4)
        return unless sig=='GGUF' || sig=='FUGG'
      end
      @candidates+=1
      puts "해시 계산 중  #{safe(path)}"
      f.rewind
      digest=Digest::SHA256.new
      remaining=opened.size
      while remaining>0
        data=f.read([remaining,1024*1024].min)
        raise EOFError,'파일이 검사 도중 짧아졌습니다.' if !data || data.empty?
        digest.update(data)
        remaining-=data.bytesize
      end
      after=f.stat
      raise IOError,'검사 도중 파일이 변경되었습니다.' unless opened.size==after.size && opened.mtime==after.mtime && opened.ctime==after.ctime
      result=digest.hexdigest
      @hashed+=1
      if (label=@known[result])
        @hits+=1
        @matches << path if @matches.length<MAX_HITS
        puts "[공개 악성 해시 일치] #{safe(path)}  #{result}  #{safe(label)}"
      else
        puts "[등록 해시 불일치] #{safe(path)}  #{result}"
      end
    end
  end

  def walk(path,rootdev,depth)
    st=File.lstat(path)
    if st.symlink? || st.dev!=rootdev
      @skip+=1
      return
    end
    if st.directory? || st.file?
      if dataless?(path)
        @skip+=1
        return
      end
    end
    if st.directory?
      return issue(path,'폴더 깊이 한도 256') if depth>256
      Dir.open(path,encoding: Encoding::BINARY) do |dir|
        dir.each do |name|
          next if name=='.' || name=='..'
          @visited+=1
          child=File.join(path,name)
          if @plan.key?(child)
            @skip+=1 unless @plan[child]
            next
          end
          now=Process.clock_gettime(Process::CLOCK_MONOTONIC)
          if now-@last>=5
            warn "탐색 #{@visited}개 · 후보 #{@candidates}개 · #{safe(path)}"
            @last=now
          end
          walk(child,rootdev,depth+1)
        end
      end
    elsif st.file?
      examine(path,st)
    else
      @skip+=1
    end
  rescue SystemCallError,IOError => e
    issue(path,e.message)
  end

  def run
    setup_darwin
    @plan=volumes
    roots=@plan.keys.select{|p| @plan[p]}
    raise '검색할 로컬 디스크를 찾지 못했습니다.' if roots.empty?
    puts "전체 로컬 드라이브 · 해시 전용 검사 (공개 SHA-256 #{@known.length}개, 구조 검사 생략)"
    puts '중단하려면 Ctrl+C를 누르세요.'
    roots.each do |root|
      begin
        puts "검색 위치  #{safe(root)}"
        walk(root,File.lstat(root).dev,0)
      rescue SystemCallError,IOError => e
        issue(root,e.message)
      end
    end
    puts "탐색 #{@visited}개 · 후보 #{@candidates}개 · 해시 완료 #{@hashed}개 · 공개 악성 해시 일치 #{@hits}개 · 오류 #{@errors}건 · 제외 #{@skip}개"
    @matches.each{|p| puts "일치 경로  #{safe(p)}"}
    puts "처음 #{MAX_HITS}개 일치 경로를 다시 표시했습니다." if @hits>MAX_HITS
    puts '등록된 해시와 대조한 결과입니다. 새 변종 및 시스템 감염 여부는 추가 확인이 필요합니다.'
    @hits>0 ? 1 : (@errors>0 ? 2 : 0)
  end
end

if __FILE__==$PROGRAM_NAME
  begin
    STDOUT.sync=true
    exit MacHashSweep.new(File.expand_path('../src/indicators.tsv',__dir__)).run
  rescue Interrupt
    warn '사용자가 중단했습니다. 전체 검사가 완료되지 않았습니다.'
    exit 2
  rescue StandardError => e
    warn "검사 준비 오류  #{e.message}"
    exit 2
  end
end

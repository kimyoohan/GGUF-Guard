// This utility is compiled locally by Windows PowerShell with the installed .NET Framework.
// Paths are traversed by the Win32 Unicode APIs, which also support long local paths.
using System;
using System.IO;
using System.Text;
using System.Diagnostics;
using System.ComponentModel;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public sealed class GgufLocalSweep {
    const uint Directory = 0x10, Device = 0x40;
    const uint SkipFlags = 0x400 | 0x1000 | 0x40000 | 0x400000; // reparse, offline, recall-on-open/data
    const uint OpenFlags = 0x00200000 | 0x00100000 | 0x02000000; // open-reparse, no-recall, backup semantics
    const int MaxIssues = 32;
    static readonly IntPtr Invalid = new IntPtr(-1);

    [StructLayout(LayoutKind.Sequential)]
    struct FileInfoBytes {
        public uint Attr;
        public System.Runtime.InteropServices.ComTypes.FILETIME Created, Access, Written;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct FindData {
        public uint Attr;
        public System.Runtime.InteropServices.ComTypes.FILETIME Created, Access, Written;
        public uint SizeHigh, SizeLow, Reserved0, Reserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=260)] public string Name;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=14)] public string ShortName;
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint create, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h, out FileInfoBytes info);
    [DllImport("kernel32.dll")] static extern uint GetFileType(SafeFileHandle h);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)] static extern IntPtr FindFirstFileW(string pattern, out FindData d);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)] static extern bool FindNextFileW(IntPtr h, out FindData d);
    [DllImport("kernel32.dll")] static extern bool FindClose(IntPtr h);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint GetDriveTypeW(string root);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)] static extern IntPtr FindFirstVolumeW(StringBuilder name, uint chars);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)] static extern bool FindNextVolumeW(IntPtr h, StringBuilder name, uint chars);
    [DllImport("kernel32.dll")] static extern bool FindVolumeClose(IntPtr h);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern bool GetVolumePathNamesForVolumeNameW(string guid, [Out] char[] paths, uint length, out uint required);

    readonly Dictionary<string,string> known = new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
    readonly List<string> matchPaths = new List<string>();
    long visited, candidates, hashed, matches, skipped, errors;
    readonly Stopwatch progress = Stopwatch.StartNew();
    readonly byte[] magic = new byte[4];
    readonly byte[] hashChunk = new byte[1024*1024];

    static string Show(string path) {
        if (path.StartsWith(@"\\?\") && path.Length>5 && path[5]==':') path=path.Substring(4);
        StringBuilder text = new StringBuilder();
        foreach (char c in path) {
            if (Char.IsControl(c) || Char.GetUnicodeCategory(c)==System.Globalization.UnicodeCategory.Format)
                text.Append("\\u").Append(((int)c).ToString("X4"));
            else text.Append(c);
        }
        return text.ToString();
    }
    void Issue(string path, string message) {
        errors++;
        if(errors<=MaxIssues) Console.Error.WriteLine("검사 미완료  {0}  ({1})",Show(path),Show(message));
        if(errors==MaxIssues+1) Console.Error.WriteLine("개별 오류 경로는 처음 32건까지 표시합니다. 전체 건수는 집계합니다.");
    }
    static string LastError(int code) { return new Win32Exception(code).Message; }
    static bool IsLocal(string root) { uint type=GetDriveTypeW(root); return type==2 || type==3; }
    void ReadIndicators(string path) {
        foreach(string line in File.ReadAllLines(path,Encoding.UTF8)) {
            if(line.Length==0 || line.StartsWith("#")) continue;
            int tab=line.IndexOf('\t');
            if(tab!=64) throw new InvalidDataException("해시 자료 형식을 확인하세요.");
            string hash=line.Substring(0,tab);
            foreach(char c in hash) if(!Uri.IsHexDigit(c)) throw new InvalidDataException("잘못된 SHA-256");
            known.Add(hash,line.Substring(tab+1));
        }
        if(known.Count==0) throw new InvalidDataException("공개 해시 목록이 비어 있습니다.");
    }
    IEnumerable<string> Roots() {
        HashSet<string> roots=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(string root in Environment.GetLogicalDrives()) {
            if(IsLocal(root)) roots.Add(@"\\?\"+root);
            else skipped++;
        }
        // A mounted volume can be available only through a folder mount. Its
        // OS-issued GUID root lets us safely scan without following junctions.
        StringBuilder name=new StringBuilder(1024);
        IntPtr h=FindFirstVolumeW(name,(uint)name.Capacity);
        if(h==Invalid) { Issue("볼륨 목록",LastError(Marshal.GetLastWin32Error())); return roots; }
        try {
            do {
                string guid=name.ToString();
                if(IsLocal(guid)) {
                    char[] paths=new char[512]; uint need;
                    bool ok=GetVolumePathNamesForVolumeNameW(guid,paths,(uint)paths.Length,out need);
                    if(!ok && Marshal.GetLastWin32Error()==234 && need>0 && need<=1048576){
                        paths=new char[(int)need];ok=GetVolumePathNamesForVolumeNameW(guid,paths,need,out need);
                    }
                    if(!ok) Issue(guid,LastError(Marshal.GetLastWin32Error()));
                    else {
                        string[] visible=new string(paths).Split(new char[]{'\0'},StringSplitOptions.RemoveEmptyEntries);
                        bool letter=false;
                        foreach(string m in visible) if(m.Length==3&&m[1]==':'&&m[2]=='\\') letter=true;
                        if(visible.Length>0&&!letter) roots.Add(guid);
                    }
                }
                name.Length=0;
            } while(FindNextVolumeW(h,name,(uint)name.Capacity));
            int err=Marshal.GetLastWin32Error(); if(err!=18) Issue("볼륨 목록",LastError(err));
        } finally { FindVolumeClose(h); }
        return roots;
    }
    static bool Same(FileInfoBytes a,FileInfoBytes b) {
        return a.Volume==b.Volume && a.IndexHigh==b.IndexHigh && a.IndexLow==b.IndexLow &&
            a.SizeHigh==b.SizeHigh && a.SizeLow==b.SizeLow &&
            a.Written.dwHighDateTime==b.Written.dwHighDateTime && a.Written.dwLowDateTime==b.Written.dwLowDateTime;
    }
    void Inspect(string path, bool named) {
        using(SafeFileHandle h=CreateFileW(path,0x80000000,3,IntPtr.Zero,3,OpenFlags,IntPtr.Zero)) {
            if(h.IsInvalid){Issue(path,LastError(Marshal.GetLastWin32Error()));return;}
            FileInfoBytes before,after;
            if(!GetFileInformationByHandle(h,out before)){Issue(path,LastError(Marshal.GetLastWin32Error()));return;}
            if((before.Attr&(SkipFlags|Directory|Device))!=0 || GetFileType(h)!=1){skipped++;return;}
            using(FileStream file=new FileStream(h,FileAccess.Read,4096,false)) {
                if(!named) {
                    int read=0;
                    while(read<4){int n=file.Read(magic,read,4-read);if(n==0)break;read+=n;}
                    if(read!=4 || !(magic[0]==71&&magic[1]==71&&magic[2]==85&&magic[3]==70 || magic[0]==70&&magic[1]==85&&magic[2]==71&&magic[3]==71))return;
                }
                candidates++;
                Console.WriteLine("해시 계산 중  {0}",Show(path));
                file.Position=0;string digest;
                using(SHA256 sha=SHA256.Create()){
                    ulong remaining=((ulong)before.SizeHigh<<32)|before.SizeLow;
                    while(remaining>0){
                        int wanted=(int)Math.Min((ulong)hashChunk.Length,remaining);
                        int n=file.Read(hashChunk,0,wanted);
                        if(n==0)throw new EndOfStreamException("검사 중 파일이 짧아졌습니다.");
                        sha.TransformBlock(hashChunk,0,n,hashChunk,0);
                        remaining-=(uint)n;
                    }
                    sha.TransformFinalBlock(hashChunk,0,0);
                    digest=BitConverter.ToString(sha.Hash).Replace("-","").ToLowerInvariant();
                }
                if(!GetFileInformationByHandle(h,out after)||!Same(before,after)){Issue(path,"검사 중 파일이 변경됐거나 상태를 확인할 수 없습니다.");return;}
                hashed++;string label;
                if(known.TryGetValue(digest,out label)){
                    matches++; if(matchPaths.Count<16) matchPaths.Add(path); Console.WriteLine("[공개 악성 해시 일치] {0}  {1}  {2}",Show(path),digest,Show(label));
                }else Console.WriteLine("[등록 해시 불일치] {0}  {1}",Show(path),digest);
            }
        }
    }
    void Walk(string path,int depth) {
        if(depth>256){Issue(path,"폴더 깊이 한도 256");return;}
        using(SafeFileHandle guard=CreateFileW(path,0,3,IntPtr.Zero,3,OpenFlags,IntPtr.Zero)){
            if(guard.IsInvalid){Issue(path,LastError(Marshal.GetLastWin32Error()));return;}
            FileInfoBytes dir;
            if(!GetFileInformationByHandle(guard,out dir)){Issue(path,LastError(Marshal.GetLastWin32Error()));return;}
            if((dir.Attr&Directory)==0 || (dir.Attr&SkipFlags)!=0){skipped++;return;}
            string prefix=path.EndsWith("\\")? path:path+"\\";
            FindData d; IntPtr h=FindFirstFileW(prefix+"*",out d);
            if(h==Invalid){int e=Marshal.GetLastWin32Error();if(e!=2)Issue(path,LastError(e));return;}
            try {
                do{
                    if(d.Name=="."||d.Name=="..") continue;
                    visited++;
                    string child=prefix+d.Name;
                    if(progress.Elapsed.TotalSeconds>=5){Console.Error.WriteLine("탐색 {0}개 · 후보 {1}개 · {2}",visited,candidates,Show(path));progress.Restart();}
                    if((d.Attr&(SkipFlags|Device))!=0){skipped++;continue;}
                    try{
                        if((d.Attr&Directory)!=0) Walk(child,depth+1);
                        else {
                            bool named=d.Name.EndsWith(".gguf",StringComparison.OrdinalIgnoreCase);
                            if(named||d.SizeHigh!=0||d.SizeLow>=4) Inspect(child,named);
                        }
                    }catch(IOException e){Issue(child,e.Message);}
                     catch(UnauthorizedAccessException e){Issue(child,e.Message);}
                }while(FindNextFileW(h,out d));
                int err=Marshal.GetLastWin32Error();if(err!=18) Issue(path,LastError(err));
            }finally{FindClose(h);}
        }
    }
    public static int Run(string indicatorFile) {
        GgufLocalSweep s=new GgufLocalSweep();
        s.ReadIndicators(indicatorFile);
        Console.WriteLine("전체 로컬 드라이브 · 해시 전용 검사 (공개 SHA-256 {0}개, 구조 검사 생략)\n중단하려면 Ctrl+C를 누르세요.",s.known.Count);
        int roots=0;
        foreach(string path in s.Roots()){roots++;Console.WriteLine("검색 위치  "+Show(path));s.Walk(path,0);}
        if(roots==0)s.Issue("로컬 디스크","읽을 수 있는 로컬 디스크를 찾지 못했습니다.");
        Console.WriteLine("탐색 {0}개 · 후보 {1}개 · 해시 완료 {2}개 · 공개 악성 해시 일치 {3}개 · 오류 {4}건 · 제외 {5}개",s.visited,s.candidates,s.hashed,s.matches,s.errors,s.skipped);
        foreach(string path in s.matchPaths) Console.WriteLine("일치 경로  "+Show(path));
        if(s.matches>16) Console.WriteLine("처음 16개 일치 경로를 다시 표시했습니다.");
        Console.WriteLine("등록된 해시와 대조한 결과입니다. 새 변종 및 시스템 감염 여부는 추가 확인이 필요합니다.");
        return s.matches>0?1:(s.errors>0?2:0);
    }
}

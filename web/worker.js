"use strict";

const MIB = 1024 * 1024;
const CACHE_LIMIT = 64 * MIB;
const MAX_FETCH = 8 * MIB;
const MAX_PASSES = 32;
const MAX_RESULTS = 10000;
const decoder = new TextDecoder();
let wasm;
let active;
let windows = [];
let cacheBytes = 0;
let missing = null;
let bridgeError = "";
let progressState = null;
let previousUpdate = 0;
let readId = 0;
const pending = new Map();

function progress(force = false) {
  const now = performance.now();
  if (progressState && (force || now - previousUpdate >= 150)) {
    previousUpdate = now;
    self.postMessage({type: "progress", ...progressState});
  }
}

function selectFile(index, size) {
  active = {index, size};
  windows = [];
  cacheBytes = 0;
  missing = null;
  bridgeError = "";
}

function fetchRange(offset, length) {
  if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(length) || length < 0 ||
      length > MAX_FETCH || offset < 0 || offset > active.size - length) {
    throw new Error("파일의 읽기 범위를 벗어났습니다.");
  }
  const id = ++readId;
  const promise = new Promise((resolve, reject) => pending.set(id, {resolve, reject, length}));
  self.postMessage({type: "read", id, index: active.index, offset, length});
  return promise;
}

// A cached window is independent of the WASM memory and remains valid if it grows.
function cachedAt(offset) {
  for (const window of windows) {
    if (window.start <= offset && offset < window.end) return window;
  }
  return null;
}

function addWindow(start, data) {
  if (!data.length) return;
  windows.push({start, end: start + data.length, data});
  windows.sort((a, b) => a.start - b.start);
  cacheBytes += data.length;
}

// Rust's parser is synchronous. On a missing range, end this pass, fetch only the
// needed window on the host, and retry. Neither hashing nor list parsing uses replay.
function readRange(offset, address, length) {
  if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) ||
      length < 0 || offset > active.size - length) {
    bridgeError = "파일 범위를 벗어난 읽기 요청입니다.";
    return -1;
  }
  const destination = new Uint8Array(wasm.memory.buffer, address >>> 0, length);
  let copied = 0;
  while (copied < length) {
    const position = offset + copied;
    const window = cachedAt(position);
    if (!window) {
      if (!missing) missing = {offset: position, length: length - copied};
      return -1;
    }
    const n = Math.min(length - copied, window.end - position);
    const source = position - window.start;
    destination.set(window.data.subarray(source, source + n), copied);
    copied += n;
  }
  return length;
}

function response(pointer) {
  return JSON.parse(decoder.decode(new Uint8Array(wasm.memory.buffer, pointer >>> 0, wasm.result_len())));
}

function failedRow(detail) {
  return {status: "inconclusive", incomplete: true, sha256: null, version: null, tensors: null,
    metadata: null, findings: [{code: "read_error", detail}]};
}

function partial(row, code, detail) {
  if (row.status === "structure_ok") row.status = "inconclusive";
  row.incomplete = true;
  row.findings.push({code, detail});
  return row;
}

async function inspectStructure(size) {
  let row;
  for (let pass = 0; pass < MAX_PASSES; pass++) {
    missing = null;
    row = response(wasm.inspect(size, 0));
    if (bridgeError) return partial(row, "bridge_bounds", bridgeError);
    if (!missing) return row;
    // Remove the synthetic "read failed" associated with cache misses. Actual
    // storage failures and resource limits are reported with their own reason.
    row.findings = row.findings.filter(finding => finding.code !== "read_error");
    const {offset, length} = missing;
    const previous = windows.find(win => win.end === offset);
    const desired = Math.min(MAX_FETCH, Math.max(length, previous ? previous.data.length * 2 : MIB));
    const next = windows.find(win => win.start > offset);
    const amount = Math.min(desired, (next ? next.start : size) - offset, CACHE_LIMIT - cacheBytes);
    if (pass + 1 === MAX_PASSES || amount <= 0) break;
    try {
      addWindow(offset, await fetchRange(offset, amount));
      progressState.bytesRead += amount;
      progress();
    } catch (error) {
      return partial(row, "read_error", "파일 구조를 읽을 수 없습니다. " + String(error.message || error));
    }
  }
  return partial(row, "browser_structure_limit", "브라우저 구조 검사 한도(캐시 64 MiB 또는 최대 32회 읽기 단계)에 도달했습니다.");
}

async function applyHash(row, size) {
  progressState.phase = "hash";
  progressState.hashed = 0;
  progress();
  wasm.hash_start();
  try {
    for (let offset = 0; offset < size;) {
      const length = Math.min(MIB, size - offset);
      const window = cachedAt(offset);
      const cached = window && offset + length <= window.end;
      const chunk = cached ? window.data.subarray(offset - window.start, offset - window.start + length)
        : await fetchRange(offset, length);
      if (!cached) progressState.bytesRead += chunk.length;
      const address = wasm.transfer_ptr() >>> 0;
      new Uint8Array(wasm.memory.buffer, address, length).set(chunk);
      if (wasm.hash_update(length) !== 1) throw new Error("SHA-256 입력 블록을 처리하지 못했습니다.");
      offset += length;
      progressState.hashed = offset;
      progress();
    }
    const result = response(wasm.hash_finish());
    if (result.error || !/^[a-f0-9]{64}$/.test(result.sha256 || "")) {
      throw new Error(result.error || "SHA-256 결과를 읽을 수 없습니다.");
    }
    row.sha256 = result.sha256;
    if (result.match_status) {
      row.status = result.match_status;
      row.findings.push({code: result.code, detail: result.detail});
    }
    return row;
  } catch (error) {
    if (error instanceof WebAssembly.RuntimeError) throw error;
    return partial(row, "hash_failed", "전체 파일 해시를 계산하지 못했습니다. " + String(error.message || error));
  }
}

async function isCandidate(entry) {
  if (/\.gguf$/i.test(entry.name)) return true;
  if (entry.size < 4) return false;
  const header = await fetchRange(0, 4);
  const magic = String.fromCharCode(...header);
  return magic === "GGUF" || magic === "FUGG";
}

async function scan(data) {
  const loaded = await WebAssembly.instantiate(data.binary, {local: {read_range: readRange}});
  wasm = loaded.instance.exports;
  let listCount = 0;
  if (data.full && data.list) {
    if (data.list.size > MAX_FETCH) throw new Error("사용자 차단 목록은 8 MiB 이하만 지원합니다.");
    selectFile(-1, data.list.size);
    if (data.list.size) addWindow(0, await fetchRange(0, data.list.size));
    const result = response(wasm.set_list(data.list.size));
    if (missing || bridgeError || result.error) throw new Error(result.error || bridgeError || "차단 목록을 읽지 못했습니다.");
    listCount = result.count;
  }
  self.postMessage({type: "ready", listCount});
  let visited = 0, skipped = 0, results = 0;
  for (const entry of data.entries) {
    if (results >= MAX_RESULTS) break;
    const {path, size} = entry;
    selectFile(visited, size);
    progressState = {visited, skipped, path, size, phase: "structure", bytesRead: 0};
    progress(visited === 0);
    let row;
    try {
      if (!Number.isSafeInteger(size) || size < 0) throw new Error("브라우저가 파일 크기를 정확히 표시할 수 없습니다.");
      if (data.folder && !(await isCandidate(entry))) {
        skipped++; visited++;
        continue;
      }
      row = await inspectStructure(size);
      if (data.full) row = await applyHash(row, size);
    } catch (error) {
      row = failedRow(String(error.message || error));
      if (error instanceof WebAssembly.RuntimeError) {
        self.postMessage({type: "row", row: {...row, path, size}, visited: visited + 1, skipped});
        throw new Error("검사 엔진이 이 파일에서 중단되었습니다. 완료한 결과를 저장할 수 있습니다.");
      }
    }
    visited++; results++;
    self.postMessage({type: "row", row: {...row, path, size}, visited, skipped});
  }
  self.postMessage({type: "done", visited, skipped, capped: visited < data.entries.length});
}

self.onmessage = ({data}) => {
  if (data.type === "read_reply") {
    const request = pending.get(data.id);
    if (!request) return;
    pending.delete(data.id);
    if (data.error || !data.buffer || data.buffer.byteLength !== request.length) {
      request.reject(new Error(data.error || "요청한 범위를 모두 읽지 못했습니다."));
    } else {
      request.resolve(new Uint8Array(data.buffer));
    }
    return;
  }
  if (data.type === "start") {
    scan(data).catch(error => self.postMessage({type: "fatal", message: String(error.message || error)}));
  }
};

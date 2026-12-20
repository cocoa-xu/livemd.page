// ============================================================================
// browserFs(dirHandle, opts): unkernel 9P Fs adapter for Chromium's
// File System Access API (window.showDirectoryPicker()).
//
// Design choices:
//   - Works on the main thread directly with unkernel WorkerKernel.mount().
//   - Writable open files buffer edits in memory for coherent random read/write
//     and truncate, flushing atomically via createWritable() on fsync() and
//     close() (avoids creating a .crswap file on every 4 KiB write chunk).
//   - Unsupported POSIX metadata ops (chmod, chown, utimes) no-op cleanly so
//     Linux tools do not fail spuriously; symlink/link are omitted so unkernel
//     returns EOPNOTSUPP/EPERM automatically.
// ============================================================================

const ERRNO = {
  EPERM: 1,
  ENOENT: 2,
  EIO: 5,
  EACCES: 13,
  EEXIST: 17,
  ENOTDIR: 20,
  EISDIR: 21,
  EINVAL: 22,
  EROFS: 30,
  ENOTEMPTY: 39,
  EOPNOTSUPP: 95,
};

class BrowserFsError extends Error {
  constructor(code, message) {
    super(message ? `${code}: ${message}` : code);
    this.name = "FsError";
    this.code = code;
    this.errno = ERRNO[code] ?? ERRNO.EIO;
  }
}

function mapDomError(err, fallback = "EIO") {
  if (err && typeof err === "object" && typeof err.errno === "number") return err;
  const name = err && err.name;
  if (name === "NotFoundError") return new BrowserFsError("ENOENT", err.message);
  if (name === "NotAllowedError" || name === "SecurityError") return new BrowserFsError("EACCES", err.message);
  if (name === "TypeMismatchError") return new BrowserFsError("ENOTDIR", err.message);
  if (name === "InvalidModificationError") return new BrowserFsError("ENOTEMPTY", err.message);
  if (name === "NoModificationAllowedError") return new BrowserFsError("EROFS", err.message);
  return new BrowserFsError(fallback, err?.message || String(err));
}

function splitPath(p) {
  const raw = String(p || "/");
  const out = [];
  for (const s of raw.split("/")) {
    if (!s || s === ".") continue;
    if (s === "..") {
      throw new BrowserFsError("EACCES", "Path traversal segment '..' is not allowed");
    }
    out.push(s);
  }
  return out;
}

async function resolveDir(root, parts) {
  let cur = root;
  for (const part of parts) {
    try {
      cur = await cur.getDirectoryHandle(part);
    } catch (err) {
      throw mapDomError(err, "ENOENT");
    }
  }
  return cur;
}

async function resolveEntry(root, p) {
  const parts = splitPath(p);
  if (parts.length === 0) {
    return { kind: "directory", handle: root, parent: null, name: "" };
  }
  const parent = await resolveDir(root, parts.slice(0, -1));
  const name = parts[parts.length - 1];
  try {
    const fh = await parent.getFileHandle(name);
    return { kind: "file", handle: fh, parent, name };
  } catch (fileErr) {
    if (fileErr?.name === "TypeMismatchError") {
      try {
        const dh = await parent.getDirectoryHandle(name);
        return { kind: "directory", handle: dh, parent, name };
      } catch (dirErr) {
        throw mapDomError(dirErr, "ENOENT");
      }
    }
    if (fileErr?.name === "NotFoundError") {
      throw new BrowserFsError("ENOENT", p);
    }
    throw mapDomError(fileErr, "EIO");
  }
}

async function entryExists(parent, name) {
  try {
    await parent.getFileHandle(name);
    return "file";
  } catch (e) {
    if (e?.name === "TypeMismatchError") return "directory";
    if (e?.name === "NotFoundError") return null;
    throw mapDomError(e);
  }
}

class ReadOnlyBrowserFile {
  constructor(handle) {
    this.handle = handle;
  }

  async getattr() {
    try {
      const f = await this.handle.getFile();
      return { type: "file", mode: 0o644, size: f.size, mtimeMs: f.lastModified };
    } catch (err) {
      throw mapDomError(err);
    }
  }

  async read(offset, length) {
    try {
      const f = await this.handle.getFile();
      if (offset >= f.size || length <= 0) return new Uint8Array(0);
      const end = Math.min(f.size, offset + length);
      const buf = await f.slice(offset, end).arrayBuffer();
      return new Uint8Array(buf);
    } catch (err) {
      throw mapDomError(err);
    }
  }
}

class WritableBrowserFile {
  constructor(handle, initialBytes, dirty = false) {
    this.handle = handle;
    const bytes = initialBytes instanceof Uint8Array ? initialBytes : new Uint8Array(initialBytes || 0);
    this.buf = bytes;
    this.size = bytes.byteLength;
    this.dirty = dirty;
    this.mtimeMs = Date.now();
    this._flushing = Promise.resolve();
  }

  _ensureCapacity(end) {
    if (end <= this.buf.byteLength) return;
    const nextCap = Math.max(4096, this.buf.byteLength * 2, end);
    const next = new Uint8Array(nextCap);
    if (this.size > 0) {
      next.set(this.buf.subarray(0, this.size), 0);
    }
    this.buf = next;
  }

  getattr() {
    return { type: "file", mode: 0o644, size: this.size, mtimeMs: this.mtimeMs };
  }

  read(offset, length) {
    if (offset >= this.size || length <= 0) return new Uint8Array(0);
    const end = Math.min(this.size, offset + length);
    return this.buf.subarray(0, this.size).slice(offset, end);
  }

  write(offset, data) {
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    const end = offset + bytes.byteLength;
    if (end > this.buf.byteLength) {
      this._ensureCapacity(end);
    }
    if (offset > this.size) {
      this.buf.fill(0, this.size, offset);
    }
    this.buf.set(bytes, offset);
    if (end > this.size) {
      this.size = end;
    }
    this.dirty = true;
    this.mtimeMs = Date.now();
    return bytes.byteLength;
  }

  setattr(attr) {
    if (typeof attr.size === "number") {
      const target = Math.max(0, attr.size);
      if (target < this.size) {
        this.buf.fill(0, target, this.size);
        this.size = target;
        if (this.buf.byteLength > 65536 && target < this.buf.byteLength / 4) {
          const shrunk = new Uint8Array(Math.max(4096, target));
          if (target > 0) shrunk.set(this.buf.subarray(0, target), 0);
          this.buf = shrunk;
        }
      } else if (target > this.size) {
        this._ensureCapacity(target);
        this.buf.fill(0, this.size, target);
        this.size = target;
      }
      this.dirty = true;
      this.mtimeMs = Date.now();
    }
  }

  async fsync() {
    if (!this.dirty) {
      await this._flushing;
      if (!this.dirty) return;
    }
    const snapshot = this.buf.subarray(0, this.size).slice();
    this.dirty = false;
    const flushPromise = this._flushing.then(async () => {
      try {
        const writable = await this.handle.createWritable();
        try {
          await writable.write(snapshot);
        } catch (writeErr) {
          await writable.abort?.().catch(() => {});
          throw writeErr;
        }
        await writable.close();
      } catch (err) {
        this.dirty = true;
        throw mapDomError(err);
      }
    });
    this._flushing = flushPromise.catch(() => {});
    return flushPromise;
  }

  async close() {
    await this.fsync();
    await this._flushing;
  }
}

/**
 * Create an unkernel Fs backed by a Chromium FileSystemDirectoryHandle.
 * @param {FileSystemDirectoryHandle} rootHandle
 * @param {{ readOnly?: boolean }} [opts]
 */
export function browserFs(rootHandle, opts = {}) {
  const readOnly = Boolean(opts.readOnly);

  const fsObj = {
    async getattr(path) {
      const entry = await resolveEntry(rootHandle, path);
      if (entry.kind === "directory") {
        return { type: "dir", mode: readOnly ? 0o555 : 0o755 };
      }
      try {
        const f = await entry.handle.getFile();
        return {
          type: "file",
          mode: readOnly ? 0o444 : 0o644,
          size: f.size,
          mtimeMs: f.lastModified,
        };
      } catch (err) {
        throw mapDomError(err);
      }
    },

    async readdir(path) {
      const entry = await resolveEntry(rootHandle, path);
      if (entry.kind !== "directory") throw new BrowserFsError("ENOTDIR", path);
      const out = [];
      try {
        for await (const [name, handle] of entry.handle.entries()) {
          out.push({
            name,
            type: handle.kind === "directory" ? "dir" : "file",
          });
        }
      } catch (err) {
        throw mapDomError(err);
      }
      return out;
    },

    async open(path, flags) {
      const wantsWrite = Boolean(flags?.write || flags?.truncate || flags?.append);
      if (readOnly && wantsWrite) throw new BrowserFsError("EROFS", path);
      const entry = await resolveEntry(rootHandle, path);
      if (entry.kind !== "file") throw new BrowserFsError("EISDIR", path);
      if (!wantsWrite) return new ReadOnlyBrowserFile(entry.handle);
      try {
        let bytes;
        if (flags?.truncate) {
          bytes = new Uint8Array(0);
        } else {
          const f = await entry.handle.getFile();
          bytes = new Uint8Array(await f.arrayBuffer());
        }
        return new WritableBrowserFile(entry.handle, bytes, Boolean(flags?.truncate));
      } catch (err) {
        throw mapDomError(err);
      }
    },
  };

  if (!readOnly) {
    fsObj.create = async (path) => {
      const parts = splitPath(path);
      if (!parts.length) throw new BrowserFsError("EINVAL", path);
      const parent = await resolveDir(rootHandle, parts.slice(0, -1));
      const name = parts[parts.length - 1];
      if (await entryExists(parent, name)) throw new BrowserFsError("EEXIST", path);
      try {
        const fh = await parent.getFileHandle(name, { create: true });
        return new WritableBrowserFile(fh, new Uint8Array(0), true);
      } catch (err) {
        throw mapDomError(err);
      }
    };

    fsObj.mkdir = async (path) => {
      const parts = splitPath(path);
      if (!parts.length) throw new BrowserFsError("EEXIST", path);
      const parent = await resolveDir(rootHandle, parts.slice(0, -1));
      const name = parts[parts.length - 1];
      if (await entryExists(parent, name)) throw new BrowserFsError("EEXIST", path);
      try {
        await parent.getDirectoryHandle(name, { create: true });
      } catch (err) {
        throw mapDomError(err);
      }
    };

    fsObj.remove = async (path, dir) => {
      const entry = await resolveEntry(rootHandle, path);
      if (!entry.parent) throw new BrowserFsError("EINVAL", path);
      if (dir && entry.kind !== "directory") throw new BrowserFsError("ENOTDIR", path);
      if (!dir && entry.kind === "directory") throw new BrowserFsError("EISDIR", path);
      try {
        if (dir) {
          for await (const _ of entry.handle.entries()) {
            throw new BrowserFsError("ENOTEMPTY", path);
          }
        }
        await entry.parent.removeEntry(entry.name);
      } catch (err) {
        throw mapDomError(err);
      }
    };

    fsObj.rename = async (from, to) => {
      const fromParts = splitPath(from);
      const toParts = splitPath(to);
      if (!fromParts.length) throw new BrowserFsError("EINVAL", from);
      if (!toParts.length) throw new BrowserFsError("EINVAL", to);
      const src = await resolveEntry(rootHandle, from);
      if (!src.parent) throw new BrowserFsError("EINVAL", from);
      if (fromParts.join("/") === toParts.join("/")) {
        return;
      }
      const dstParent = await resolveDir(rootHandle, toParts.slice(0, -1));
      const dstName = toParts[toParts.length - 1];
      try {
        if (typeof src.handle.move === "function") {
          await src.handle.move(dstParent, dstName);
          return;
        }
        if (src.kind !== "file") {
          throw new BrowserFsError("EOPNOTSUPP", "Directory rename requires FileSystemHandle.move()");
        }
        const f = await src.handle.getFile();
        const dstFh = await dstParent.getFileHandle(dstName, { create: true });
        if (typeof src.handle.isSameEntry === "function" && (await src.handle.isSameEntry(dstFh))) {
          return;
        }
        const w = await dstFh.createWritable();
        try {
          await w.write(await f.arrayBuffer());
        } catch (writeErr) {
          await w.abort?.().catch(() => {});
          throw writeErr;
        }
        await w.close();
        await src.parent.removeEntry(src.name);
      } catch (err) {
        throw mapDomError(err);
      }
    };

    fsObj.setattr = async (path, attr) => {
      if (typeof attr?.size !== "number") return;
      const entry = await resolveEntry(rootHandle, path);
      if (entry.kind !== "file") throw new BrowserFsError("EISDIR", path);
      try {
        const target = Math.max(0, attr.size);
        let next;
        if (target === 0) {
          next = new Uint8Array(0);
        } else {
          const f = await entry.handle.getFile();
          if (target < f.size) {
            next = new Uint8Array(await f.slice(0, target).arrayBuffer());
          } else if (target === f.size) {
            return;
          } else {
            const cur = new Uint8Array(await f.arrayBuffer());
            next = new Uint8Array(target);
            next.set(cur.subarray(0, Math.min(cur.byteLength, target)), 0);
          }
        }
        const w = await entry.handle.createWritable();
        try {
          await w.write(next);
        } catch (writeErr) {
          await w.abort?.().catch(() => {});
          throw writeErr;
        }
        await w.close();
      } catch (err) {
        throw mapDomError(err);
      }
    };
  }

  return fsObj;
}

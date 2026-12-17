'use strict'
// Differential oracle: runs node-tar's ORIGINAL [CHECKPATH] method text and
// Node v16.6.0 lib/path.js (both vendored verbatim in ./src) inside a vm
// context, on inert strings. Nothing is extracted, opened or written: the
// context has no fs, no require of real modules, only the shims below.
// Input: JSON array on stdin of {platform, cwd, process_cwd, drive_cwds,
// version, path, type, readentry}. Output: JSON array on stdout.
const fs = require('fs')
const vm = require('vm')
const SRC = __dirname + '/src/'
const read = f => fs.readFileSync(SRC + f, 'utf8')

const primordials = {
  FunctionPrototypeBind: (f, t, ...a) => f.bind(t, ...a),
  StringPrototypeCharCodeAt: (s, i) => s.charCodeAt(i),
  StringPrototypeIndexOf: (s, x, i) => s.indexOf(x, i),
  StringPrototypeLastIndexOf: (s, x, i) => s.lastIndexOf(x, i),
  StringPrototypeReplace: (s, a, b) => s.replace(a, b),
  StringPrototypeSlice: (s, a, b) => s.slice(a, b),
  StringPrototypeToLowerCase: s => s.toLowerCase(),
}
const constants = {
  CHAR_UPPERCASE_A: 65, CHAR_LOWERCASE_A: 97, CHAR_UPPERCASE_Z: 90,
  CHAR_LOWERCASE_Z: 122, CHAR_DOT: 46, CHAR_FORWARD_SLASH: 47,
  CHAR_BACKWARD_SLASH: 92, CHAR_COLON: 58, CHAR_QUESTION_MARK: 63,
}
const validators = {
  validateString: (v, n) => { if (typeof v !== 'string') throw new TypeError(n) },
  validateObject: (v, n) => { if (v === null || typeof v !== 'object') throw new TypeError(n) },
}
// fake process shared by every module in the context; fields set per case
const fakeProcess = { platform: 'linux', env: {}, _cwd: '/', cwd () { return this._cwd } }

function load (file, requireMap) {
  const module = { exports: {} }
  const ctx = vm.createContext({ module, exports: module.exports, primordials,
    process: fakeProcess,
    require: n => { if (n in requireMap) return requireMap[n]; throw new Error('blocked require ' + n) } })
  vm.runInContext(read(file), ctx, { filename: file })
  return module.exports
}

const nodePath = load('node-v16.6.0-path.js',
  { 'internal/constants': constants, 'internal/validators': validators })
const wc = load('node-tar-v6.1.9-winchars.js', {})

function checkpathFn (version, platPath, normPath, strip, isWindows) {
  const src = read(`node-tar-v${version}-unpack.js`)
  const start = src.indexOf('  [CHECKPATH] (entry) {')
  const end = src.indexOf('\n  }\n', start)
  const body = src.slice(start + '  [CHECKPATH] (entry) '.length, end + 4)
  const ctx = vm.createContext({ path: platPath, normPath, stripAbsolutePath: strip,
    wc, isWindows, process: fakeProcess })
  return vm.runInContext('(function (entry) ' + body + ')', ctx)
}

const out = []
for (const c of JSON.parse(fs.readFileSync(0, 'utf8'))) {
  const win = c.platform === 'win32'
  fakeProcess.platform = win ? 'win32' : 'linux'
  fakeProcess.env = Object.assign({}, c.drive_cwds || {})
  fakeProcess._cwd = c.process_cwd || c.cwd
  const platPath = win ? nodePath.win32 : nodePath.posix
  // modules reading process.platform at load time are loaded per case
  const normPath = c.version >= '6.1.8'
    ? load(`node-tar-v${c.version}-normalize-windows-path.js`, {}) : null
  const strip = c.version === '6.1.0' ? null
    : load(`node-tar-v${c.version}-strip-absolute-path.js`, { path: nodePath })
  const fn = checkpathFn(c.version, platPath, normPath, strip, win)
  const warns = []
  // Unpack constructor: v6.1.0/6.1.1 `path.resolve(cwd)`, v6.1.8+ normPath(...)
  const cwd = normPath ? normPath(platPath.resolve(c.cwd)) : platPath.resolve(c.cwd)
  const self = { strip: 0, preservePaths: false, win32: win, cwd,
    warn: (code, msg) => warns.push(msg) }
  // ReadEntry constructor: v6.1.0/6.1.1 `this.path = header.path`,
  // v6.1.8/6.1.9 `this.path = normPath(header.path)`; c.readentry=false skips it
  const p = (normPath && c.readentry !== false) ? normPath(c.path) : c.path
  const entry = { path: p, type: c.type || 'File', linkpath: '' }
  let ret
  try { ret = fn.call(self, entry) } catch (e) { ret = 'THROW ' + e.message }
  out.push({ id: c.id, ret, warns, entry_path: entry.path, absolute: entry.absolute === undefined ? null : entry.absolute, cwd })
}
process.stdout.write(JSON.stringify(out))

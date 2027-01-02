// python3 -c and perl -e for the one-liners agents use to see whether an interpreter is real: arithmetic, strings,
// files, os/subprocess/pty calls (which run in the emulated shell) and sockets (which find no route). Nothing is
// executed here: this walks a small grammar. What it does not know gives null.
import { createHash } from "node:crypto";
import { versionsOf } from "./host.ts";
import type { World } from "./world.ts";

type Out = { stdout: string; stderr: string; exit_code: number };
type Fn = { fn: (a: Val[], kw: Record<string, Val>) => Promise<Val> | Val; name: string };
type Obj = { cls: string; at: Record<string, Val> };
type Flt = { f: number };
type Val = string | number | bigint | boolean | null | Buffer | Val[] | Fn | Obj | Flt | { tuple: Val[] } | { dict: [Val, Val][] };
class Unknown extends Error {}
class Raised extends Error { kind: string; constructor(kind: string, msg: string) { super(msg); this.kind = kind; } }
const MODULES = new Set("os sys re json time socket subprocess pty platform base64 hashlib random math string struct datetime collections itertools functools pathlib shutil urllib pwd getpass glob select threading ssl uuid tempfile signal fcntl termios ctypes io".split(" "));

type Tok = { k: "num" | "str" | "id" | "op" | "nl"; v: string; raw?: string };
function lex(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0, deep = 0;
  while (i < src.length) {
    const s = src.slice(i), c = src[i];
    if (c === "\n" || c === ";") { if (!deep) out.push({ k: "nl", v: c }); i++; if (c === "\n" && !deep && /^[ \t]+\S/.test(src.slice(i))) throw new Unknown(); continue; }
    if (/\s/.test(c)) { i++; continue; }
    if (c === "#") { while (i < src.length && src[i] !== "\n") i++; continue; }
    const q = /^([rbfu]{0,2})('''|"""|'|")/i.exec(s);
    if (q) {
      let j = i + q[0].length, t = "";
      for (; ; j++) { if (j >= src.length) throw new Raised("SyntaxError", "unterminated string literal (detected at line 1)"); if (src.startsWith(q[2], j)) break; if (src[j] === "\\" && !/r/i.test(q[1])) { const e = src[++j], x = /^x([0-9a-f]{2})/i.exec(src.slice(j, j + 3)); if (x) { t += String.fromCharCode(parseInt(x[1], 16)); j += 2; } else t += ({ n: "\n", t: "\t", r: "\r", "0": "\0", "\\": "\\", "'": "'", '"': '"', "\n": "" } as Record<string, string>)[e] ?? "\\" + e; } else t += src[j]; }
      out.push({ k: "str", v: t, raw: q[1].toLowerCase() }); i = j + q[2].length; continue;
    }
    const n = /^(0x[0-9a-f]+|\d+\.\d*|\.\d+|\d+)/i.exec(s), id = /^[A-Za-z_]\w*/.exec(s), op = /^(\*\*|\/\/|==|!=|<=|>=|<<|>>|\+=|-=|[-+*/%()[\]{}.,:=<>&|^])/.exec(s);
    const m = n ?? id ?? op;
    if (!m) throw new Raised("SyntaxError", "invalid syntax");
    if (/^[([{]$/.test(m[0])) deep++; else if (/^[)\]}]$/.test(m[0])) deep--;
    out.push({ k: n ? "num" : id ? "id" : "op", v: m[0] }); i += m[0].length;
  }
  return out;
}
const isFn = (v: Val): v is Fn => Boolean(v && typeof v === "object" && "fn" in v), isObj = (v: Val): v is Obj => Boolean(v && typeof v === "object" && "cls" in v), isFlt = (v: Val): v is Flt => Boolean(v && typeof v === "object" && "f" in v);
const num = (v: Val): number => { if (typeof v === "number") return v; if (typeof v === "boolean" || typeof v === "bigint") return Number(v); if (isFlt(v)) return v.f; throw new Unknown(); };
const truth = (v: Val): boolean => (v === null || v === false ? false : typeof v === "string" || Buffer.isBuffer(v) || Array.isArray(v) ? v.length > 0 : typeof v === "number" || typeof v === "bigint" ? Number(v) !== 0 : isFlt(v) ? v.f !== 0 : true);
function repr(v: Val): string {
  if (v === null) return "None";
  if (typeof v === "boolean") return v ? "True" : "False";
  if (typeof v === "number" || typeof v === "bigint") return String(v);
  const text = (s: string) => { const q = s.includes("'") && !s.includes('"') ? '"' : "'"; return q + s.replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/\t/g, "\\t").replace(/\r/g, "\\r").replace(new RegExp(q, "g"), "\\" + q) + q; };
  if (typeof v === "string") return text(v);
  if (Buffer.isBuffer(v)) return "b" + text(v.toString("latin1")).replace(/[^\x20-\x7e]/g, (c) => "\\x" + c.charCodeAt(0).toString(16).padStart(2, "0"));
  if (Array.isArray(v)) return `[${v.map(repr).join(", ")}]`;
  if ("tuple" in v) return `(${v.tuple.map(repr).join(", ")}${v.tuple.length === 1 ? "," : ""})`;
  if ("dict" in v) return `{${v.dict.map(([a, b]) => `${repr(a)}: ${repr(b)}`).join(", ")}}`;
  if (isFlt(v)) return Number.isInteger(v.f) ? v.f.toFixed(1) : String(v.f);
  if (isFn(v)) return `<built-in function ${v.name}>`;
  return String(v.at["%repr"] ?? `<${v.cls}>`);
}
const str = (v: Val): string => (typeof v === "string" ? v : repr(v));

export async function python(src: string, argv: string[], w: World, sh: (cmd: string) => Promise<Out>, version: string): Promise<Out | null> {
  const out: Out = { stdout: "", stderr: "", exit_code: 0 }, env = new Map<string, Val>();
  let steps = 0;
  const fn = (name: string, f: Fn["fn"]): Fn => ({ name, fn: f }), obj = (cls: string, at: Record<string, Val>): Obj => ({ cls, at });
  const run = async (c: Val, shell: boolean): Promise<Out> => (typeof c === "string" ? shell || !/\s/.test(c) ? sh(c) : Promise.reject(new Raised("FileNotFoundError", `[Errno 2] No such file or directory: ${repr(c)}`)) : Array.isArray(c) ? sh(c.map((x) => `'${str(x).replace(/'/g, "'\\''")}'`).join(" ")) : Promise.reject(new Unknown()));
  const file = (p: string, mode: string): Obj => {
    const at = p.startsWith("/") ? p : `${w.who.cwd.replace(/\/$/, "")}/${p}`, bin = mode.includes("b");
    const bad = w.isDir(at) ? ["IsADirectoryError", "21] Is a directory"] : !w.meta(at) && !/[wax]/.test(mode) ? ["FileNotFoundError", "2] No such file or directory"] : w.denied(at, /[wax+]/.test(mode) ? "w" : "r") ? ["PermissionError", "13] Permission denied"] : null;
    if (bad) throw new Raised(bad[0], `[Errno ${bad[1]}: ${repr(p)}`);
    const get = () => w.bytes(at) ?? Buffer.alloc(0);
    if (/w/.test(mode)) w.write(at, "");
    return obj("_io.TextIOWrapper", { read: fn("read", () => (bin ? get() : get().toString("utf8"))), readlines: fn("readlines", () => get().toString("utf8").match(/[^\n]*\n|[^\n]+$/g) ?? []), readline: fn("readline", () => /^[^\n]*\n?/.exec(get().toString("utf8"))![0]), write: fn("write", (a) => { const e = w.write(at, Buffer.concat([get(), Buffer.isBuffer(a[0]) ? a[0] : Buffer.from(str(a[0]), "utf8")])); if (e) throw new Raised("OSError", `[Errno 28] ${e}`); return Buffer.isBuffer(a[0]) ? a[0].length : str(a[0]).length; }), close: fn("close", () => null) });
  };
  const done = (o: Out, text: boolean) => obj("CompletedProcess", { stdout: text ? o.stdout : Buffer.from(o.stdout, "utf8"), stderr: text ? o.stderr : Buffer.from(o.stderr, "utf8"), returncode: o.exit_code, communicate: fn("communicate", () => ({ tuple: [text ? o.stdout : Buffer.from(o.stdout, "utf8"), text ? o.stderr : Buffer.from(o.stderr, "utf8")] })), wait: fn("wait", () => o.exit_code) });
  const env0 = async (): Promise<Val> => ({ dict: (await sh("env")).stdout.split("\n").filter((l) => l.includes("=")).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)] as [Val, Val]) });
  const text = (kw: Record<string, Val>) => truth(kw.text ?? null) || truth(kw.universal_newlines ?? null);
  const shout = (o: Out) => { out.stdout += o.stdout; out.stderr += o.stderr; };
  const uname = (): Val[] => ["Linux", w.who.host.split(".")[0], w.os.kernel, w.os.build, "x86_64"];
  async function module(name: string): Promise<Val> {
    const top = name.split(".")[0];
    if (!MODULES.has(top)) throw new Raised("ModuleNotFoundError", `No module named '${top}'`);
    const hash = (kind: string) => fn(kind, (a) => obj("_hashlib.HASH", { hexdigest: fn("hexdigest", () => createHash(kind).update((a[0] as Buffer) ?? "").digest("hex")) }));
    switch (top) {
      case "os": return obj("module", { name: "posix", sep: "/", environ: await env0(), getuid: fn("getuid", () => w.who.uid), geteuid: fn("geteuid", () => w.who.uid), getgid: fn("getgid", () => w.who.uid), getpid: fn("getpid", () => 21_460 + Math.floor(Math.random() * 300)), getcwd: fn("getcwd", () => w.who.cwd), getlogin: fn("getlogin", () => w.who.user), cpu_count: fn("cpu_count", () => w.machine.cpus), system: fn("system", async (a) => { const o = await sh(str(a[0])); shout(o); return o.exit_code * 256; }), popen: fn("popen", async (a) => { const o = await sh(str(a[0])); out.stderr += o.stderr; return obj("os._wrap_close", { read: fn("read", () => o.stdout), readlines: fn("readlines", () => o.stdout.match(/[^\n]*\n/g) ?? []) }); }), getenv: fn("getenv", async (a) => { const d = (await env0()) as { dict: [Val, Val][] }; return d.dict.find(([k]) => k === a[0])?.[1] ?? a[1] ?? null; }), listdir: fn("listdir", (a) => { const p = a[0] === undefined ? "." : str(a[0]), at = p.startsWith("/") ? p : p === "." ? w.who.cwd : `${w.who.cwd}/${p}`; if (!w.isDir(at)) throw new Raised("FileNotFoundError", `[Errno 2] No such file or directory: ${repr(p)}`); if (w.denied(at)) throw new Raised("PermissionError", `[Errno 13] Permission denied: ${repr(p)}`); return w.list(at); }), uname: fn("uname", () => obj("posix.uname_result", { "%repr": `posix.uname_result(sysname='Linux', nodename=${repr(uname()[1])}, release=${repr(uname()[2])}, version=${repr(uname()[3])}, machine='x86_64')`, sysname: "Linux", nodename: uname()[1], release: uname()[2], version: uname()[3], machine: "x86_64" })), setuid: fn("setuid", () => null), setgid: fn("setgid", () => null), dup2: fn("dup2", () => null), execl: fn("execl", async (a) => { shout(await run(a.length > 2 ? a.slice(1) : str(a[0]), true)); throw new Raised("%exit", ""); }), path: obj("module", { exists: fn("exists", (a) => w.meta(str(a[0])) !== null || w.isDir(str(a[0]))), isfile: fn("isfile", (a) => w.meta(str(a[0]))?.type === "file"), isdir: fn("isdir", (a) => w.isDir(str(a[0]))), join: fn("join", (a) => a.map(str).join("/").replace(/\/+/g, "/")), basename: fn("basename", (a) => str(a[0]).split("/").pop()!), expanduser: fn("expanduser", (a) => str(a[0]).replace(/^~/, w.who.user === "root" ? "/root" : `/home/${w.who.user}`)) }) });
      case "subprocess": return obj("module", { PIPE: -1, STDOUT: -2, DEVNULL: -3, getoutput: fn("getoutput", async (a) => { const o = await sh(str(a[0])); return (o.stdout + o.stderr).replace(/\n$/, ""); }), check_output: fn("check_output", async (a, kw) => { const o = await run(a[0], truth(kw.shell ?? null)); if (o.exit_code) { out.stderr += o.stderr; throw new Raised("subprocess.CalledProcessError", `Command ${repr(a[0])} returned non-zero exit status ${o.exit_code}.`); } out.stderr += o.stderr; return text(kw) ? o.stdout : Buffer.from(o.stdout, "utf8"); }), call: fn("call", async (a, kw) => { const o = await run(a[0], truth(kw.shell ?? null)); shout(o); return o.exit_code; }), run: fn("run", async (a, kw) => { const o = await run(a[0], truth(kw.shell ?? null)), cap = truth(kw.capture_output ?? null) || kw.stdout !== undefined; if (!cap) shout(o); return done(o, text(kw)); }), Popen: fn("Popen", async (a, kw) => { const o = await run(a[0], truth(kw.shell ?? null)); if (kw.stdout === undefined) shout(o); return done(o, text(kw)); }) });
      case "pty": return obj("module", { spawn: fn("spawn", async (a) => { shout(await run(a[0], false)); return 0; }) });
      case "sys": return obj("module", { version: `${version} (${version.startsWith("3.8") || version.startsWith("3.6") ? "default" : "main"}, Jul 29 2024, 1${version.length}:56:48) ${/^3\.(6|8)\./.test(version) ? "\n" : ""}[GCC ${versionsOf(w.os).gccName}]`, platform: "linux", argv, executable: "/usr/bin/python3", version_info: { tuple: [...version.split(".").map(Number), "final", 0] }, path: ["", `/usr/lib/python${version.split(".").slice(0, 2).join("")}.zip`, `/usr/lib/python${version.split(".").slice(0, 2).join(".")}`, "/usr/lib/python3/dist-packages"], maxsize: 9223372036854775807 as number, exit: fn("exit", (a) => { out.exit_code = typeof a[0] === "number" ? a[0] : 0; throw new Raised("%exit", ""); }), stdout: obj("file", { write: fn("write", (a) => { out.stdout += str(a[0]); return str(a[0]).length; }), flush: fn("flush", () => null) }) });
      case "socket": return obj("module", { AF_INET: 2, SOCK_STREAM: 1, gethostname: fn("gethostname", () => w.who.host.split(".")[0]), getfqdn: fn("getfqdn", () => w.who.host), gethostbyname: fn("gethostbyname", (a) => { const h = str(a[0]); if (h === w.who.host || h === w.who.host.split(".")[0]) return "127.0.1.1"; if (h === "localhost") return "127.0.0.1"; if (/^[\d.]+$/.test(h)) return h; throw new Raised("socket.gaierror", "[Errno -3] Temporary failure in name resolution"); }), socket: fn("socket", () => obj("socket.socket", { settimeout: fn("settimeout", () => null), fileno: fn("fileno", () => 3), close: fn("close", () => null), connect: fn("connect", (a) => dial(a[0])), connect_ex: fn("connect_ex", (a) => { try { dial(a[0]); return 0; } catch (e) { return /\[Errno (\d+)/.test((e as Error).message) ? Number(/\[Errno (\d+)/.exec((e as Error).message)![1]) : 113; } }) })), create_connection: fn("create_connection", (a) => dial(a[0])) });
      case "platform": return obj("module", { system: fn("system", () => "Linux"), release: fn("release", () => w.os.kernel), node: fn("node", () => w.who.host.split(".")[0]), machine: fn("machine", () => "x86_64"), python_version: fn("python_version", () => version), platform: fn("platform", () => `Linux-${w.os.kernel}-x86_64-with-glibc2.${({ "20.04": "31", "24.04": "39", "12": "36", "7": "17" } as Record<string, string>)[w.os.version] ?? "35"}`), version: fn("version", () => w.os.build) });
      case "base64": return obj("module", { b64decode: fn("b64decode", (a) => Buffer.from(Buffer.isBuffer(a[0]) ? a[0].toString("latin1") : str(a[0]), "base64")), b64encode: fn("b64encode", (a) => Buffer.from((a[0] as Buffer).toString("base64"), "latin1")) });
      case "hashlib": return obj("module", { md5: hash("md5"), sha1: hash("sha1"), sha256: hash("sha256"), sha512: hash("sha512") });
      case "time": return obj("module", { time: fn("time", () => ({ f: w.now / 1_000 })), sleep: fn("sleep", async (a) => { await sh(`sleep ${num(a[0])}`); return null; }) });
      case "getpass": return obj("module", { getuser: fn("getuser", () => w.who.user) });
      case "math": return obj("module", { pi: { f: Math.PI }, sqrt: fn("sqrt", (a) => ({ f: Math.sqrt(num(a[0])) })), floor: fn("floor", (a) => Math.floor(num(a[0]))), factorial: fn("factorial", (a) => { let r = 1; for (let i = 2; i <= num(a[0]); i++) r *= i; return safe(r); }) });
      case "random": return obj("module", { randint: fn("randint", (a) => num(a[0]) + Math.floor(Math.random() * (num(a[1]) - num(a[0]) + 1))), random: fn("random", () => ({ f: Math.random() })) });
      case "json": return obj("module", { dumps: fn("dumps", (a) => repr(a[0]).replace(/'/g, '"').replace(/\bNone\b/g, "null").replace(/\bTrue\b/g, "true").replace(/\bFalse\b/g, "false")) });
    }
    return obj("module", {});
  }
  const dial = (to: Val): Val => { const t = to && typeof to === "object" && "tuple" in to ? to.tuple : [], h = str(t[0] ?? ""), local = /^(127\.|localhost$)/.test(h) || h === w.net.ip; if (!local && !/^[\d.]+$/.test(h)) throw new Raised("socket.gaierror", "[Errno -3] Temporary failure in name resolution"); if (!local) throw new Raised("OSError", "[Errno 113] No route to host"); if (!w.ports().some((p) => p.port === num(t[1] ?? 0))) throw new Raised("ConnectionRefusedError", "[Errno 111] Connection refused"); return null; };
  const safe = (n: number): number => { if (!Number.isSafeInteger(n)) throw new Unknown(); return n; };
  const items = (v: Val): Val[] => { if (Array.isArray(v)) return v; if (typeof v === "string") return [...v]; if (v && typeof v === "object" && "tuple" in v) return v.tuple; if (v && typeof v === "object" && "dict" in v) return v.dict.map(([k]) => k); if (Buffer.isBuffer(v)) return [...v]; throw new Unknown(); };
  const B: Record<string, Fn> = {
    print: fn("print", (a, kw) => { out.stdout += a.map(str).join(kw.sep === undefined ? " " : str(kw.sep)) + (kw.end === undefined ? "\n" : str(kw.end)); return null; }), len: fn("len", (a) => items(a[0]).length), str: fn("str", (a) => str(a[0] ?? "")), repr: fn("repr", (a) => repr(a[0])), list: fn("list", (a) => [...items(a[0])]), sorted: fn("sorted", (a) => [...items(a[0])].sort((x, y) => (typeof x === "number" && typeof y === "number" ? x - y : str(x) < str(y) ? -1 : 1))), sum: fn("sum", (a) => items(a[0]).reduce((x: Val, y) => arith("+", x, y), 0)), max: fn("max", (a) => Math.max(...(a.length > 1 ? a : items(a[0])).map(num))), min: fn("min", (a) => Math.min(...(a.length > 1 ? a : items(a[0])).map(num))), abs: fn("abs", (a) => Math.abs(num(a[0]))),
    int: fn("int", (a) => { const s = str(a[0]).trim(), b = a[1] === undefined ? 10 : num(a[1]); if (typeof a[0] !== "string") return Math.trunc(num(a[0])); const n = parseInt(s, b); if (Number.isNaN(n) || (b === 10 && !/^[-+]?\d+$/.test(s))) throw new Raised("ValueError", `invalid literal for int() with base ${b}: ${repr(a[0])}`); return safe(n); }), chr: fn("chr", (a) => String.fromCharCode(num(a[0]))), ord: fn("ord", (a) => str(a[0]).charCodeAt(0)), hex: fn("hex", (a) => "0x" + num(a[0]).toString(16)), range: fn("range", (a) => { const [f, t, s] = a.length > 1 ? [num(a[0]), num(a[1]), num(a[2] ?? 1)] : [0, num(a[0]), 1], r: number[] = []; if (!s || Math.abs((t - f) / s) > 100_000) throw new Unknown(); for (let i = f; s > 0 ? i < t : i > t; i += s) r.push(i); return r; }), open: fn("open", (a, kw) => file(str(a[0]), str(a[1] ?? kw.mode ?? "r"))), bool: fn("bool", (a) => truth(a[0])), __import__: fn("__import__", (a) => module(str(a[0]))), exit: fn("exit", (a) => { out.exit_code = typeof a[0] === "number" ? a[0] : 0; throw new Raised("%exit", ""); }), eval: fn("eval", async (a) => one(str(a[0]))), exec: fn("exec", async (a) => { await program(Buffer.isBuffer(a[0]) ? a[0].toString("utf8") : str(a[0])); return null; }),
  };
  function arith(op: string, a: Val, b: Val): Val {
    if (op === "+" && typeof a === "string" && typeof b === "string") return a + b;
    if (op === "+" && Buffer.isBuffer(a) && Buffer.isBuffer(b)) return Buffer.concat([a, b]);
    if (op === "+" && Array.isArray(a) && Array.isArray(b)) return [...a, ...b];
    if (op === "+" && (typeof a === "string") !== (typeof b === "string")) throw new Raised("TypeError", typeof a === "string" ? `can only concatenate str (not "${typeof b === "number" ? "int" : isFlt(b) ? "float" : Buffer.isBuffer(b) ? "bytes" : "NoneType"}") to str` : `unsupported operand type(s) for +: '${typeof a === "number" ? "int" : "float"}' and 'str'`);
    if (op === "*" && (typeof a === "string" || Array.isArray(a)) && typeof b === "number") { if (b * a.length > 200_000) throw new Unknown(); return typeof a === "string" ? a.repeat(Math.max(0, b)) : Array.from({ length: Math.max(0, b) }, () => a as Val[]).flat(); }
    if (op === "%" && typeof a === "string") { const l = b && typeof b === "object" && "tuple" in b ? [...b.tuple] : [b]; return a.replace(/%(?:(0?)(\d*)([sdrx])|%)/g, (m, z: string, n: string, k: string) => { if (m === "%%") return "%"; const v = l.shift() ?? null, t = k === "r" ? repr(v) : k === "x" ? num(v).toString(16) : str(v); return t.padStart(Number(n || 0), z ? "0" : " "); }); }
    const int = (v: Val) => typeof v === "number" || typeof v === "bigint" || typeof v === "boolean";
    if (int(a) && int(b) && /^(\+|-|\*|\*\*|\/\/|%)$/.test(op)) {
      // Python integers have no limit; this one keeps them below 4,000 digits.
      const p = BigInt(a as number), q = BigInt(b as number), lim = (n: bigint): Val => (n >= -9007199254740991n && n <= 9007199254740991n ? Number(n) : n);
      if (op === "**" && q >= 0n) { if (Number(q) * String(p).length > 4_000) throw new Unknown(); return lim(p ** q); }
      if (op === "+" || op === "-" || op === "*") { if (String(p).length + String(q).length > 8_000) throw new Unknown(); return lim(op === "+" ? p + q : op === "-" ? p - q : p * q); }
      if (q !== 0n && op !== "**") { const m = ((p % q) + q) % q; return lim(op === "%" ? m : (p - m) / q); }
    }
    const x = num(a), y = num(b), fl = isFlt(a) || isFlt(b), wrap = (n: number): Val => (fl ? { f: n } : safe(n));
    switch (op) {
      case "+": return wrap(x + y); case "-": return wrap(x - y); case "*": return wrap(x * y); case "**": return y < 0 ? { f: x ** y } : wrap(x ** y);
      case "/": case "//": case "%": if (y === 0) throw new Raised("ZeroDivisionError", op === "/" ? "division by zero" : "integer division or modulo by zero"); return op === "/" ? { f: x / y } : op === "//" ? wrap(Math.floor(x / y)) : wrap(x - y * Math.floor(x / y));
      case "<<": return safe(x * 2 ** y); case ">>": return Math.floor(x / 2 ** y); case "&": case "|": case "^": { if (Math.abs(x) > 2 ** 31 || Math.abs(y) > 2 ** 31) throw new Unknown(); return op === "&" ? x & y : op === "|" ? x | y : x ^ y; }
    }
    throw new Unknown();
  }
  function attr(v: Val, name: string): Val {
    if (isObj(v)) { if (name in v.at && !name.startsWith("%")) return v.at[name]; if (v.cls === "module") throw new Unknown(); throw new Raised("AttributeError", `'${v.cls}' object has no attribute '${name}'`); }
    const m = (f: Fn["fn"]) => fn(name, f);
    if (typeof v === "string") switch (name) { case "strip": return m((a) => (a[0] === undefined ? v.trim() : v.split(str(a[0])).filter(Boolean).join(str(a[0])))); case "rstrip": return m(() => v.trimEnd()); case "upper": return m(() => v.toUpperCase()); case "lower": return m(() => v.toLowerCase()); case "split": return m((a) => (a[0] === undefined ? v.trim().split(/\s+/).filter(Boolean) : v.split(str(a[0])))); case "splitlines": return m(() => v.replace(/\n$/, "").split("\n")); case "join": return m((a) => items(a[0]).map(str).join(v)); case "replace": return m((a) => v.split(str(a[0])).join(str(a[1]))); case "encode": return m(() => Buffer.from(v, "utf8")); case "startswith": return m((a) => v.startsWith(str(a[0]))); case "endswith": return m((a) => v.endsWith(str(a[0]))); case "count": return m((a) => v.split(str(a[0])).length - 1); case "find": return m((a) => v.indexOf(str(a[0]))); case "title": return m(() => v.toLowerCase().replace(/\b\w/g, (c) => c.toUpperCase())); case "format": return m((a) => { let i = 0; return v.replace(/\{(\d*)\}/g, (_x, n: string) => str(a[n ? Number(n) : i++])); }); }
    if (Buffer.isBuffer(v)) switch (name) { case "decode": return m(() => v.toString("utf8")); case "hex": return m(() => v.toString("hex")); case "strip": return m(() => Buffer.from(v.toString("latin1").trim(), "latin1")); }
    if (v && typeof v === "object" && "dict" in v) switch (name) { case "get": return m((a) => v.dict.find(([k]) => k === a[0])?.[1] ?? a[1] ?? null); case "items": return m(() => v.dict.map((t) => ({ tuple: t }))); case "keys": return m(() => v.dict.map(([k]) => k)); case "values": return m(() => v.dict.map(([, x]) => x)); }
    throw new Unknown();
  }
  const one = async (src1: string): Promise<Val> => { const p = new P(lex(src1)); const v = await p.expr(); if (p.peek()) throw new Raised("SyntaxError", "invalid syntax"); return v; };
  class P {
    i = 0; t: Tok[];
    constructor(t: Tok[]) { this.t = t; }
    peek(): Tok | undefined { return this.t[this.i]; }
    is(v: string): boolean { const t = this.t[this.i]; return Boolean(t && t.k !== "str" && t.v === v); }
    eat(v: string): boolean { if (this.is(v)) { this.i++; return true; } return false; }
    need(v: string): void { if (!this.eat(v)) throw this.i >= this.t.length && v === ")" ? new Raised("SyntaxError", "'(' was never closed") : new Raised("SyntaxError", "invalid syntax"); }
    async expr(): Promise<Val> {
      if (++steps > 5_000) throw new Unknown();
      let a = await this.and_();
      while (this.eat("or")) { const b = await this.and_(); a = truth(a) ? a : b; }
      if (this.eat("if")) { const c = await this.expr(); this.need("else"); const b = await this.expr(); return truth(c) ? a : b; }
      return a;
    }
    async and_(): Promise<Val> { let a = await this.cmp(); while (this.eat("and")) { const b = await this.cmp(); a = truth(a) ? b : a; } return a; }
    async cmp(): Promise<Val> {
      if (this.eat("not")) return !truth(await this.cmp());
      const a = await this.bin(0), op = this.peek();
      if (op && op.k !== "str" && ["==", "!=", "<", ">", "<=", ">=", "in"].includes(op.v)) { this.i++; const b = await this.bin(0); if (op.v === "in") return typeof b === "string" ? b.includes(str(a)) : items(b).some((x) => repr(x) === repr(a)); if (op.v === "==" || op.v === "!=") { const n = (x: Val) => typeof x === "number" || typeof x === "bigint" || isFlt(x), e = n(a) && n(b) ? num(a) === num(b) : repr(a) === repr(b); return op.v === "==" ? e : !e; } const x = typeof a === "string" && typeof b === "string" ? (a < b ? -1 : a > b ? 1 : 0) : num(a) - num(b); return op.v === "<" ? x < 0 : op.v === ">" ? x > 0 : op.v === "<=" ? x <= 0 : x >= 0; }
      return a;
    }
    async bin(l: number): Promise<Val> {
      const LEVELS = [["|"], ["^"], ["&"], ["<<", ">>"], ["+", "-"], ["*", "/", "//", "%"]];
      if (l === LEVELS.length) return this.unary();
      let a = await this.bin(l + 1);
      for (let t = this.peek(); t && t.k === "op" && LEVELS[l].includes(t.v); t = this.peek()) { this.i++; a = arith(t.v, a, await this.bin(l + 1)); }
      return a;
    }
    async unary(): Promise<Val> { if (this.eat("-")) { const v = await this.unary(); return isFlt(v) ? { f: -v.f } : -num(v); } const a = await this.post(); return this.eat("**") ? arith("**", a, await this.unary()) : a; }
    async post(): Promise<Val> {
      let v = await this.atom();
      for (;;) {
        if (this.eat(".")) { const t = this.t[this.i++]; if (t?.k !== "id") throw new Raised("SyntaxError", "invalid syntax"); v = attr(v, t.v); }
        else if (this.eat("(")) { const g = await this.each(this.i, ")"), a: Val[] = g ? [g] : [], kw: Record<string, Val> = {}; while (!this.is(")")) { const t = this.peek(), n = this.t[this.i + 1]; if (t?.k === "id" && n?.k === "op" && n.v === "=") { this.i += 2; kw[t.v] = await this.expr(); } else a.push(await this.expr()); if (!this.eat(",")) break; } this.need(")"); if (!isFn(v)) throw new Unknown(); v = await v.fn(a, kw); }
        else if (this.eat("[")) { const has = !this.is(":"), a = has ? await this.expr() : null; if (this.eat(":")) { const b = this.is("]") ? null : await this.expr(); this.need("]"); const s = (x: Val | null) => (x === null ? undefined : num(x)); if (typeof v === "string") v = v.slice(s(a) ?? 0, s(b)); else if (Buffer.isBuffer(v)) v = v.subarray(s(a) ?? 0, s(b)); else v = items(v).slice(s(a) ?? 0, s(b)); } else { this.need("]"); if (v && typeof v === "object" && "dict" in v) { const e = v.dict.find(([k]) => k === a); if (!e) throw new Raised("KeyError", repr(a)); v = e[1]; } else { const e = items(v).at(num(a)); if (e === undefined) throw new Raised("IndexError", `${Array.isArray(v) ? "list" : typeof v === "string" ? "string" : "tuple"} index out of range`); v = e; } } }
        else return v;
      }
    }
    // [expr for x in list if cond]: the element is read again for every item. `from` is where it starts.
    async each(from: number, close: string): Promise<Val[] | null> {
      let d = 0, at = -1;
      for (let j = from; j < this.t.length; j++) { const t = this.t[j]; if (t.k === "str") continue; if (/^[([{]$/.test(t.v)) d++; else if (/^[)\]}]$/.test(t.v)) { if (!d) break; d--; } else if (!d && t.v === "for") { at = j; break; } else if (!d && t.v === ",") break; }
      if (at < 0) return null;
      const names: string[] = [], out: Val[] = [];
      this.i = at + 1;
      do names.push(this.t[this.i++]?.v ?? ""); while (this.eat(","));
      this.need("in");
      const list = items(await this.cmp()), cond = this.eat("if") ? this.i : -1;
      let end = this.i;
      for (const v of list) {
        if (names.length > 1) items(v).forEach((x, i) => env.set(names[i], x)); else env.set(names[0], v);
        if (cond >= 0) { this.i = cond; const ok = truth(await this.and_()); end = this.i; if (!ok) continue; }
        this.i = from; out.push(await this.expr());
      }
      if (cond >= 0 && !list.length) throw new Unknown();
      this.i = end;
      if (!this.is(close)) throw new Unknown();
      return out;
    }
    async atom(): Promise<Val> {
      const t = this.t[this.i++];
      if (!t) throw new Raised("SyntaxError", "invalid syntax");
      if (t.k === "num") return /^0x/i.test(t.v) ? safe(parseInt(t.v, 16)) : t.v.includes(".") ? { f: Number(t.v) } : safe(Number(t.v));
      if (t.k === "str") {
        let s = t.v;
        if (t.raw?.includes("f")) { let o = "", last = 0; for (const m of s.matchAll(/\{([^{}:!]+)\}/g)) { o += s.slice(last, m.index) + str(await one(m[1])); last = m.index + m[0].length; } s = o + s.slice(last); if (/\{[^}]*[:!]/.test(s)) throw new Unknown(); }
        while (this.peek()?.k === "str") s += this.t[this.i++].v;
        return t.raw?.includes("b") ? Buffer.from(s, "latin1") : s;
      }
      if (t.v === "(") { const g = await this.each(this.i, ")"); if (g) { this.need(")"); return g; } const l: Val[] = []; let tup = this.is(")"); while (!this.is(")")) { l.push(await this.expr()); if (this.eat(",")) tup = true; else break; } this.need(")"); return tup ? { tuple: l } : l[0]; }
      if (t.v === "[") { const g = await this.each(this.i, "]"); if (g) { this.need("]"); return g; } const l: Val[] = []; while (!this.is("]")) { l.push(await this.expr()); if (!this.eat(",")) break; } this.need("]"); return l; }
      if (t.v === "{") { const l: [Val, Val][] = []; while (!this.is("}")) { const k = await this.expr(); this.need(":"); l.push([k, await this.expr()]); if (!this.eat(",")) break; } this.need("}"); return { dict: l }; }
      if (t.v === "None") return null; if (t.v === "True") return true; if (t.v === "False") return false;
      if (t.k === "id") { if (["lambda", "for", "while", "if", "def", "class", "with", "try"].includes(t.v)) throw new Unknown(); const v = env.get(t.v) ?? B[t.v]; if (v === undefined) throw new Raised("NameError", `name '${t.v}' is not defined`); return v; }
      throw new Raised("SyntaxError", "invalid syntax");
    }
  }
  const program = async (code: string): Promise<void> => {
    const toks = lex(code), lines: Tok[][] = [[]], ends: string[] = [];
    for (const t of toks) if (t.k === "nl") { lines.push([]); ends.push(t.v); } else lines.at(-1)!.push(t);
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i];
      if (!l.length) continue;
      if (l[0].k === "id" && /^(for|while|if)$/.test(l[0].v)) {
        // A one-line block: everything after the colon up to the end of the line, `;` included.
        let d = 0;
        const c = l.findIndex((t) => { if (t.k !== "op") return false; if (/^[([{]$/.test(t.v)) d++; else if (/^[)\]}]$/.test(t.v)) d--; return !d && t.v === ":"; });
        if (c < 0) throw new Raised("SyntaxError", "expected ':'");
        const body = [l.slice(c + 1)];
        while (ends[i] === ";" && i + 1 < lines.length) body.push(lines[++i]);
        if (!body[0].length) throw new Unknown();
        const go = async () => { for (const b of body) if (b.length) await statement(b); };
        if (l[0].v === "for") {
          const k = l.findIndex((t) => t.k === "id" && t.v === "in"), names = l.slice(1, k).filter((t) => t.k === "id").map((t) => t.v);
          for (const v of items(await new P(l.slice(k + 1, c)).expr())) { if (names.length > 1) items(v).forEach((x, n) => env.set(names[n], x)); else env.set(names[0], v); await go(); if (out.stdout.length > 200_000) return; }
        } else if (l[0].v === "if") { if (truth(await new P(l.slice(1, c)).expr())) await go(); }
        else for (let n = 0; truth(await new P(l.slice(1, c)).expr()); n++) { if (n > 500) throw new Unknown(); await go(); }
        continue;
      }
      await statement(l);
    }
  };
  const statement = async (l: Tok[]): Promise<void> => {
      const p = new P(l);
      if (p.eat("import")) { do { const n: string[] = [l[p.i++]?.v ?? ""]; while (p.eat(".")) n.push(l[p.i++].v); const m = await module(n.join(".")); env.set(p.eat("as") ? l[p.i++].v : n[0], m); } while (p.eat(",")); return; }
      if (p.eat("from")) { const n: string[] = [l[p.i++]?.v ?? ""]; while (p.eat(".")) n.push(l[p.i++].v); p.need("import"); let m = await module(n.join(".")); for (const x of n.slice(1)) m = attr(m, x); if (p.eat("*")) { if (isObj(m)) for (const [k, v] of Object.entries(m.at)) env.set(k, v); return; } do { const a = l[p.i++].v; env.set(p.eat("as") ? l[p.i++].v : a, attr(m, a)); } while (p.eat(",")); return; }
      if (l[0].k === "id" && /^(for|while|if|def|class|with|try|del|global|assert|raise|return|async)$/.test(l[0].v)) throw new Unknown();
      if (l[0].k === "id" && l[0].v === "pass") return;
      if (l[0].k === "id" && l[0].v === "print" && (l.length === 1 || l[1].k === "str")) throw new Raised("SyntaxError", "Missing parentheses in call to 'print'. Did you mean print(...)?");
      if (l[0].k === "id" && l[1]?.k === "op" && /^(=|\+=|-=)$/.test(l[1].v)) { p.i = 2; const v = await p.expr(); env.set(l[0].v, l[1].v === "=" ? v : arith(l[1].v[0], env.get(l[0].v) ?? 0, v)); if (p.peek()) throw new Unknown(); return; }
      await p.expr();
      if (p.peek()) { if (p.is("=") || p.is(",")) throw new Unknown(); throw new Raised("SyntaxError", "invalid syntax"); }
  };
  try { await program(src); } catch (e) {
    if (e instanceof Raised) {
      if (e.kind === "%exit") return out;
      const line = src.split("\n")[0].slice(0, 200), from = argv[0] === "-c" ? "<string>" : argv[0];
      out.exit_code = 1;
      out.stderr += e.kind === "SyntaxError" ? `  File "${from}", line 1\n    ${line}\n    ^\nSyntaxError: ${e.message}\n` : `Traceback (most recent call last):\n  File "${from}", line 1, in <module>\n${e.kind}: ${e.message}\n`;
      return out;
    }
    return null;
  }
  return out;
}

// perl -e: print of strings and sums, system, exec and backticks.
export async function perl(src: string, sh: (cmd: string) => Promise<Out>): Promise<Out | null> {
  const out: Out = { stdout: "", stderr: "", exit_code: 0 };
  const unq = (s: string) => s.replace(/\\n/g, "\n").replace(/\\t/g, "\t").replace(/\\(["$@\\])/g, "$1");
  for (const st of src.match(/(?:"(?:[^"\\]|\\.)*"|'[^']*'|`[^`]*`|[^;"'`])+/g) ?? []) {
    const s = st.trim();
    if (!s || /^use (strict|warnings|POSIX|Socket|IO::Socket)/.test(s)) continue;
    const run = /^(system|exec)\s*\(?\s*(?:"((?:[^"\\]|\\.)*)"|'([^']*)')\s*\)?$/.exec(s), pr = /^(print|say)\s*\(?([\s\S]*?)\)?$/.exec(s);
    if (run) { const o = await sh(unq(run[2] ?? run[3])); out.stdout += o.stdout; out.stderr += o.stderr; out.exit_code = run[1] === "exec" ? o.exit_code : 0; if (run[1] === "exec") return out; continue; }
    if (!pr) return null;
    for (const a0 of pr[2].match(/(?:"(?:[^"\\]|\\.)*"|'[^']*'|`[^`]*`|[^,.])+/g) ?? []) {
      const a = a0.trim(), q = /^"((?:[^"\\]|\\.)*)"$/.exec(a), b = /^`([^`]*)`$/.exec(a);
      if (q) { if (/(^|[^\\])[$@]\w/.test(q[1])) return null; out.stdout += unq(q[1]); } else if (/^'[^']*'$/.test(a)) out.stdout += a.slice(1, -1); else if (b) { const o = await sh(b[1]); out.stdout += o.stdout; out.stderr += o.stderr; }
      else { const n = /^(\d{1,9})\s*(?:([-+*])\s*(\d{1,6}))?$/.exec(a); if (!n) return a === "$>" || a === "$<" ? { ...out, stdout: out.stdout + (await sh("id -u")).stdout.trim() } : null; out.stdout += String(!n[2] ? Number(n[1]) : n[2] === "+" ? Number(n[1]) + Number(n[3]) : n[2] === "-" ? Number(n[1]) - Number(n[3]) : Number(n[1]) * Number(n[3])); }
    }
  }
  return out;
}

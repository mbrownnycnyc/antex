// Files as the file protocols (SFTP, FTP, SMB) show them: owner, mode and date come from the engine's host, so a
// file looks the same over every one of them and in `ls -l`.
export type FsEntry = { name: string; type: "file" | "dir"; size: number; mode?: number; owner?: string; group?: string; uid?: number; gid?: number; mtime?: number; link?: string; nlink?: number }; // link: where a symbolic link points; type is then what it leads to
export type FsReply = { entries?: FsEntry[]; self?: FsEntry; error?: string };
export type FileBody = { content?: string; b64?: string; error?: string };

export const bodyOf = (r: FileBody | null): Buffer | null => (!r || r.error ? null : r.b64 ? Buffer.from(r.b64, "base64") : typeof r.content === "string" ? Buffer.from(r.content, "utf8") : null);
// Text travels as text, anything else as base64.
export const sendable = (b: Buffer): { content: string; b64?: string } => { const s = b.toString("utf8"); return Buffer.from(s, "utf8").equals(b) ? { content: s } : { content: "", b64: b.toString("base64") }; };
export const modeOf = (e: FsEntry) => e.mode ?? (e.type === "dir" ? 0o755 : 0o644);
const rwx = (m: number) => [6, 3, 0].map((s) => ((m >> s) & 4 ? "r" : "-") + ((m >> s) & 2 ? "w" : "-") + ((m >> s) & 1 ? "x" : "-")).join("");
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const p2 = (n: number) => String(n).padStart(2, "0");

// One line of `ls -l`. vsftpd prints numeric owners, sftp-server names. A date older than six months shows its year.
export function lsLine(e: FsEntry, mtime: number, names: boolean, now = Date.now()): string {
  const d = new Date(mtime * 1000), old = now / 1000 - mtime > 15_778_476 || mtime > now / 1000 + 60, m = modeOf(e), t = rwx(m), x = m & 0o1000 ? t.slice(0, 8) + (m & 1 ? "t" : "T") : t;
  const own = names ? `${(e.owner ?? "root").padEnd(8)} ${(e.group ?? e.owner ?? "root").padEnd(8)}` : `${String(e.uid ?? 0).padEnd(8)} ${String(e.gid ?? 0).padEnd(8)}`;
  return `${e.link ? "l" : e.type === "dir" ? "d" : "-"}${x} ${String(e.nlink ?? (e.type === "dir" && !e.link ? 2 : 1)).padStart(4)} ${own} ${String(e.size).padStart(8)} ${MON[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, names ? " " : "0")} ${old ? " " + d.getUTCFullYear() : `${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}`} ${e.name}${e.link && !names ? ` -> ${e.link}` : ""}`;
}

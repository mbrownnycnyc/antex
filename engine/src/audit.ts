// System activity audit (MITRE Engage EAC0003). The decoy hosts are emulated, so there is no kernel to ask:
// every action the emulator performs is reported in the shape auditd would give it, one `system_audit`
// event per action. A SIEM rule written for real hosts works on the decoys too.
export type AuditRecord = { syscall: "execve" | "openat" | "unlink" | "connect"; exe: string; args?: string[]; file?: string; access?: "read" | "write"; auid: string; uid: number; cwd?: string; exit: number; success: boolean; key: string };

const BIN: Record<string, string> = { sudo: "/usr/bin/sudo", sshd: "/usr/sbin/sshd", ip: "/usr/sbin/ip", iptables: "/usr/sbin/iptables", nft: "/usr/sbin/nft", useradd: "/usr/sbin/useradd", insmod: "/usr/sbin/insmod", modprobe: "/usr/sbin/modprobe" };
const KEYS: [string, RegExp][] = [
  ["privilege_escalation", /^(sudo|su|pkexec|chroot|nsenter|setcap)\b|chmod\s+([0-7]*[46][0-7]{3}|[ug]?\+s)|\/etc\/(sudoers|shadow)/],
  ["persistence", /\b(crontab|useradd|adduser|systemctl\s+enable)\b|authorized_keys|\/etc\/(cron|rc\.local|systemd|ld\.so\.preload)|\.bashrc/],
  ["credential_access", /\.aws\/|\.ssh\/|\.my\.cnf|\.env\b|credentials|id_(rsa|ed25519)|\bshadow\b|vault|\.wallets/],
  ["log_tampering", /(rm|truncate|shred|>)\s*[^|]*(\/var\/log|\.bash_history)|history\s+-c|unset\s+HISTFILE/],
  ["ingress_tool_transfer", /^(sudo\s+)?(curl|wget|scp|rsync|ftp|nc|ncat)\b/],
  ["exfiltration", /\b(tar|zip|gzip|pg_dump|mysqldump)\b/],
  ["discovery", /^(id|whoami|uname|ps|ss|netstat|ls|find|env|printenv|last|who|w|hostname|ip|ifconfig|cat\s+\/etc\/)\b/],
];

export function auditKey(cmd: string): string {
  const c = cmd.trim();
  return KEYS.find(([, re]) => re.test(c))?.[0] ?? "command";
}

export function auditExec(cmd: string, who: { user: string; uid: number; cwd: string }, exit: number): AuditRecord {
  const args = (cmd.trim().slice(0, 500).match(/"[^"]*"|'[^']*'|\S+/g) ?? []).slice(0, 32).map((a) => a.replace(/^(["'])(.*)\1$/, "$2"));
  const tool = args[0] ?? "";
  const exe = tool.startsWith("/") ? tool : BIN[tool] ?? `/usr/bin/${tool.replace(/[^\w.+-]/g, "") || "bash"}`;
  return { syscall: "execve", exe, args, auid: who.user, uid: who.uid, cwd: who.cwd, exit, success: exit === 0, key: auditKey(cmd) };
}

export function auditFile(file: string, access: "read" | "write", who: { user: string; uid: number }, ok: boolean): AuditRecord {
  return { syscall: "openat", exe: "/usr/lib/openssh/sftp-server", file: file.slice(0, 256), access, auid: who.user, uid: who.uid, exit: ok ? 3 : -2, success: ok, key: access === "write" ? "ingress_tool_transfer" : /credentials|\.env|\.my\.cnf|\.ssh|shadow/.test(file) ? "credential_access" : "discovery" };
}

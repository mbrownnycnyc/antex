import { test } from "node:test";
import assert from "node:assert/strict";
import { FULL, StateStore } from "../src/state.ts";
import { cheapAnswer, classify, llmEligible } from "../src/latency.ts";

const who = { user: "svc", uid: 1001, host: "app-02", kernel: "5.15.0", cwd: "/home/svc" };

test("first write wins; identical re-lock is fine, conflicting value is rejected", () => {
  const s = new StateStore();
  assert.ok(s.lock("a", { kind: "file", key: "/var/www/backup.sql", value: { size: 10 } }).ok);
  assert.ok(s.lock("a", { kind: "file", key: "/var/www/backup.sql", value: { size: 10 } }).ok);
  const r = s.lock("a", { kind: "file", key: "/var/www/backup.sql", value: { size: 99 } });
  assert.equal(r.ok, false);
  assert.ok(s.get("a", "dir", "/var/www"), "parent dirs are implied");
  assert.equal(s.get("b", "file", "/var/www/backup.sql"), undefined, "sessions are isolated");
});

test("a running process implies its binary; a dir cannot be a binary", () => {
  const s = new StateStore();
  assert.ok(s.lock("a", { kind: "process", key: "900", value: { binary: "/usr/sbin/nginx" } }).ok);
  assert.ok(s.get("a", "file", "/usr/sbin/nginx"));
  s.lock("a", { kind: "dir", key: "/opt/tool", value: {} });
  assert.equal(s.lock("a", { kind: "process", key: "901", value: { binary: "/opt/tool" } }).ok, false);
});

test("a file cannot have children and a port needs its owning process", () => {
  const s = new StateStore();
  s.lock("a", { kind: "file", key: "/etc/app.conf", value: {} });
  assert.equal(s.lock("a", { kind: "file", key: "/etc/app.conf/x", value: {} }).ok, false);
  assert.equal(s.lock("a", { kind: "port", key: "tcp/9000", value: { pid: 42 } }).ok, false);
});

test("LLM proposals are all-or-nothing, in dependency order, and may not mint creds", () => {
  const journal: string[] = [];
  const s = new StateStore({ journal: (_sid, f) => journal.push(f.key) });
  s.lock("a", { kind: "dir", key: "/srv/data", value: {} });
  const bad = s.propose("a", [
    { kind: "file", key: "/srv/new.txt", value: {} },
    { kind: "file", key: "/srv/data", value: {} },
  ]);
  assert.equal(bad.ok, false);
  assert.equal(s.get("a", "file", "/srv/new.txt"), undefined, "rolled back");
  const before = journal.length;
  const good = s.propose("a", [
    { kind: "port", key: "tcp/5432", value: { pid: 77 } },
    { kind: "process", key: "77", value: { binary: "/usr/lib/postgresql/14/bin/postgres" } },
  ]);
  assert.equal(good.ok, true, JSON.stringify(good.rejected));
  assert.ok(journal.length > before, "journal written only on commit");
  assert.equal(s.propose("a", [{ kind: "cred", key: "root", value: { pw: "x" } }]).ok, false);
});

test("cheap commands are answered from state, consistently", () => {
  const s = new StateStore();
  s.lock("a", { kind: "file", key: "/home/svc/notes.txt", value: { content: "rotate keys friday\n" } });
  s.lock("a", { kind: "process", key: "812", value: { binary: "/usr/sbin/sshd", args: "-D" } });
  s.lock("a", { kind: "port", key: "tcp/22", value: { pid: 812 } });
  assert.equal(cheapAnswer("whoami", "a", s, who), "svc\n");
  assert.equal(cheapAnswer("ls", "a", s, who), "notes.txt\n");
  assert.equal(cheapAnswer("cat notes.txt", "a", s, who), "rotate keys friday\n");
  assert.match(cheapAnswer("ps aux", "a", s, who)!, /\/usr\/sbin\/sshd -D/);
  assert.match(cheapAnswer("ss -tlnp", "a", s, who)!, /:22 /);
  assert.equal(cheapAnswer("ls /nope", "a", s, who), null);
  assert.equal(cheapAnswer("cat /etc/shadow", "a", s, who), null);
});

test("latency classes: cheap never LLM-eligible, heavy is", () => {
  for (const c of ["id", "whoami", "ls -la", "pwd", "uname -a", "cat /etc/passwd"]) {
    assert.equal(classify(c), "cheap", c);
    assert.equal(llmEligible(classify(c)), false);
  }
  for (const c of ["find / -name '*.sql'", "grep -r password /etc", "mysqldump prod", "curl http://x", "sudo tar czf /tmp/a.tgz /srv"]) {
    assert.equal(classify(c), "heavy", c);
    assert.equal(llmEligible(classify(c)), true);
  }
});

test("a session world is bounded: file floods and huge uploads end in ENOSPC, other sessions unaffected", () => {
  const s = new StateStore();
  let n = 0;
  for (; n < 6_000; n++) if (!s.lock("flood", { kind: "file", key: `/tmp/f${n}`, value: { content: "x" } }).ok) break;
  assert.ok(n < 6_000 && n >= 4_990, `stopped after ${n} files`);
  const full = s.lock("flood", { kind: "file", key: "/tmp/one-more", value: { content: "x" } });
  assert.ok(!full.ok && full.reason === FULL);
  assert.ok(s.lock("flood", { kind: "file", key: "/tmp/f1", value: { content: "x" } }).ok, "existing facts still readable/idempotent");
  const big = "y".repeat(65_536);
  let k = 0;
  for (; k < 200; k++) if (!s.lock("bytes", { kind: "file", key: `/srv/u${k}`, value: { content: big } }).ok) break;
  assert.ok(k < 200 && k >= 120, `8 MB budget stopped at ${k} x 64 KB`);
  assert.ok(s.lock("other", { kind: "file", key: "/etc/hosts", value: { content: "127.0.0.1 localhost" } }).ok);
});
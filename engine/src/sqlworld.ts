// The databases behind the PostgreSQL, MySQL and MSSQL decoys (and Elasticsearch/MCP): the template tables, the
// system catalogs, the settings and the functions of one server, on the host the other decoys show. SELECT is
// answered by sqlselect.ts. Writes never report a success that did not happen (RoE): this server is a busy
// replica, so a write ends in the error a locked or read-only server gives. Server-side command execution
// (COPY ... FROM PROGRAM, xp_cmdshell) goes back to the caller as an exploit, for the shell emulator.
import { VisitorRe } from "./visitorre.ts";
import { createHash, randomUUID } from "node:crypto";
import type { FieldSpec, TableSpec } from "./schema.ts";
import type { Os } from "./host.ts";
import { Slow, SqlError, parseSelect, runSelect, type Dialect, type Grid, type Rec, type Scope, type Source } from "./sqlselect.ts";

export type { Dialect } from "./sqlselect.ts";
export type SqlResult = { columns?: string[]; types?: string[]; cells?: (string | null)[][]; rows?: Rec[]; tag?: string; error?: string; code?: string; exploit?: string; program?: string; copy?: boolean; ms?: number };
export type SqlWorld = {
  tables: TableSpec[]; count(table: string): number; record(table: string, i: number): Rec; scan(table: string): Promise<Rec[] | null>; noisy?(table: string, i: number): Rec;
  user: string; database: string; host: string; ip: string; client: string; os: Os; now: number; boot: number; file(path: string): string | null; list(path: string): string[] | null; wire: boolean;
};

export type SqlVersions = { pg: string; pgLong: string; mysql: string; mysqlComment: string; mssql: string };
export function sqlVersions(os: Os): SqlVersions {
  const gcc = ({ "20.04": "Ubuntu 9.4.0-1ubuntu1~20.04.2) 9.4.0", "24.04": "Ubuntu 13.2.0-23ubuntu4) 13.2.0", "12": "Debian 12.2.0-14) 12.2.0", "7": "GCC) 4.8.5 20150623 (Red Hat 4.8.5-44)" } as Record<string, string>)[os.version] ?? "Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0";
  const pg = os.id === "ubuntu" ? `16.4 (Ubuntu 16.4-1.pgdg${os.version}+1)` : os.id === "debian" ? "16.4 (Debian 16.4-1.pgdg120+1)" : "16.4";
  return {
    pg, pgLong: `PostgreSQL ${pg} on x86_64-pc-linux-gnu, compiled by gcc (${gcc}, 64-bit`,
    mysql: os.id === "ubuntu" ? `8.0.39-0ubuntu0.${os.version}.${os.version === "24.04" ? 2 : 1}` : "8.0.39", mysqlComment: os.id === "ubuntu" ? "(Ubuntu)" : "MySQL Community Server - GPL",
    mssql: `Microsoft SQL Server 2022 (RTM-CU15) (KB5041321) - 16.0.4145.4 (X64) \n\tJul 26 2024 14:41:08 \n\tCopyright (C) 2022 Microsoft Corporation\n\tDeveloper Edition (64-bit) on Linux (${os.pretty}) <X64>`,
  };
}

const TEXT = (names: string): [string, string][] => names.split(" ").map((n) => { const [a, t] = n.split(":"); return [a, t ?? "text"]; });
const table = (cols: string, rows: unknown[][]): Source => { const c = TEXT(cols); return { cols: c, rows: rows.map((r) => Object.fromEntries(c.map(([n], i) => [n, r[i] ?? null]))), lenient: true }; };
const typeOf = (f: FieldSpec): string => ({ id: "int4", fk: "int4", int: "int4", money: "money", date: "timestamptz", uuid: "uuid" } as Record<string, string>)[f.kind] ?? "text";
const PG_TYPE: Record<string, string> = { int4: "integer", money: "numeric", timestamptz: "timestamp with time zone", uuid: "uuid", text: "text" }, MY_TYPE: Record<string, string> = { int4: "int", money: "decimal", timestamptz: "datetime", uuid: "char", text: "varchar" }, MS_TYPE: Record<string, string> = { int4: "int", money: "decimal", timestamptz: "datetime2", uuid: "uniqueidentifier", text: "nvarchar" };
const MY_FULL: Record<string, string> = { int4: "int", money: "decimal(12,2)", timestamptz: "datetime", uuid: "char(36)", text: "varchar(255)" };
export const PG_OID: Record<string, number> = { int4: 23, int8: 20, numeric: 1700, money: 1700, ratio: 1700, bool: 16, timestamptz: 1184, timestamp: 1114, date: 1082, float8: 701, uuid: 2950, text: 25 };
const PG_CATALOG = "pg_aggregate pg_am pg_amop pg_amproc pg_attrdef pg_attribute pg_auth_members pg_authid pg_cast pg_class pg_collation pg_constraint pg_conversion pg_database pg_db_role_setting pg_default_acl pg_depend pg_description pg_enum pg_event_trigger pg_extension pg_foreign_data_wrapper pg_foreign_server pg_foreign_table pg_index pg_inherits pg_init_privs pg_language pg_largeobject pg_largeobject_metadata pg_namespace pg_opclass pg_operator pg_opfamily pg_parameter_acl pg_partitioned_table pg_policy pg_proc pg_publication pg_publication_namespace pg_publication_rel pg_range pg_replication_origin pg_rewrite pg_seclabel pg_sequence pg_shdepend pg_shdescription pg_shseclabel pg_statistic pg_statistic_ext pg_statistic_ext_data pg_subscription pg_subscription_rel pg_tablespace pg_transform pg_trigger pg_ts_config pg_ts_config_map pg_ts_dict pg_ts_parser pg_ts_template pg_type pg_user_mapping".split(" ");
const DATABASES: Record<Dialect, string[]> = { postgres: ["postgres", "template1", "template0", "prod"], mysql: ["information_schema", "mysql", "performance_schema", "prod", "sys"], mssql: ["master", "tempdb", "model", "msdb", "prod"] };
const TIMEOUT: Record<Dialect, SqlResult> = {
  postgres: { error: "canceling statement due to statement timeout", code: "57014", ms: 10_000 }, mysql: { error: "Query execution was interrupted, maximum statement execution time exceeded", code: "3024", ms: 10_000 },
  mssql: { error: "A timeout occurred while waiting for memory resources to execute the query in resource pool 'default' (2). Rerun the query.", code: "8645", ms: 10_000 },
};
const iso = (ms: number, frac = 0) => new Date(ms).toISOString().replace("T", " ").slice(0, frac ? 20 + frac : 19);
const num = (secret: string, mod: number) => createHash("sha256").update(secret).digest().readUInt32LE(0) % mod;

function pgSettings(w: SqlWorld): Record<string, string> {
  const v = sqlVersions(w.os);
  return { allow_system_table_mods: "off", application_name: "", archive_mode: "off", autovacuum: "on", bonjour: "off", client_encoding: "UTF8", cluster_name: "16/main", config_file: "/etc/postgresql/16/main/postgresql.conf", data_checksums: "off", data_directory: "/var/lib/postgresql/16/main", DateStyle: "ISO, MDY", default_transaction_isolation: "read committed", default_transaction_read_only: "off", effective_cache_size: "4GB", fsync: "on", hba_file: "/etc/postgresql/16/main/pg_hba.conf", ident_file: "/etc/postgresql/16/main/pg_ident.conf", idle_in_transaction_session_timeout: "0", in_hot_standby: "off", integer_datetimes: "on", IntervalStyle: "postgres", is_superuser: w.user === "postgres" ? "on" : "off", lc_messages: "C.UTF-8", listen_addresses: "*", local_preload_libraries: "", lock_timeout: "3s", log_connections: "off", log_destination: "stderr", log_directory: "log", log_statement: "none", logging_collector: "off", max_connections: "100", password_encryption: "scram-sha-256", port: "5432", search_path: '"$user", public', server_encoding: "UTF8", server_version: v.pg, server_version_num: "160004", session_preload_libraries: "", shared_buffers: "128MB", shared_preload_libraries: "", ssl: "off", standard_conforming_strings: "on", statement_timeout: "10s", synchronous_commit: "on", TimeZone: "Etc/UTC", transaction_isolation: "read committed", transaction_read_only: "off", unix_socket_directories: "/var/run/postgresql", wal_level: "replica", work_mem: "4MB" };
}
function myVars(w: SqlWorld): Record<string, string> {
  const v = sqlVersions(w.os), h = createHash("sha256").update(w.host + "mysql").digest("hex");
  return { autocommit: "ON", auto_increment_increment: "1", basedir: "/usr/", bind_address: "0.0.0.0", character_set_client: "utf8mb4", character_set_connection: "utf8mb4", character_set_database: "utf8mb4", character_set_results: "utf8mb4", character_set_server: "utf8mb4", collation_connection: "utf8mb4_0900_ai_ci", collation_server: "utf8mb4_0900_ai_ci", datadir: "/var/lib/mysql/", default_storage_engine: "InnoDB", general_log: "OFF", general_log_file: `/var/lib/mysql/${w.host}.log`, have_ssl: "DISABLED", hostname: w.host, init_connect: "", innodb_buffer_pool_size: "134217728", innodb_lock_wait_timeout: "50", interactive_timeout: "28800", license: "GPL", local_infile: "OFF", log_bin: "ON", log_error: "/var/log/mysql/error.log", lower_case_table_names: "0", max_allowed_packet: "67108864", max_connections: "151", max_execution_time: "10000", net_write_timeout: "60", performance_schema: "ON", pid_file: "/var/run/mysqld/mysqld.pid", plugin_dir: "/usr/lib/mysql/plugin/", port: "3306", read_only: "ON", secure_file_priv: "/var/lib/mysql-files/", server_id: "2", server_uuid: `${h.slice(0, 8)}-${h.slice(8, 12)}-11ee-${h.slice(16, 20)}-${h.slice(20, 32)}`, socket: "/var/run/mysqld/mysqld.sock", sql_mode: "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION", super_read_only: "ON", system_time_zone: "UTC", time_zone: "SYSTEM", tmpdir: "/tmp", transaction_isolation: "REPEATABLE-READ", transaction_read_only: "OFF", version: v.mysql, version_comment: v.mysqlComment, version_compile_machine: "x86_64", version_compile_os: "Linux", wait_timeout: "28800" };
}
export function mysqlStatus(w: Pick<SqlWorld, "now" | "boot" | "host">): Record<string, string> {
  const up = Math.max(60, Math.floor((w.now - w.boot) / 1_000) - 11), q = Math.floor(up * 0.259);
  return { Aborted_connects: String(Math.floor(up / 9_000)), Connections: String(Math.floor(up / 61)), Open_tables: "806", Opened_tables: "912", Questions: String(q), Queries: String(q + 412), Slow_queries: "0", Threads_connected: "4", Threads_running: "2", Uptime: String(up) };
}

const isPriv = (w: SqlWorld, d: Dialect) => (d === "postgres" ? w.user === "postgres" : d === "mysql" ? w.user === "root" : w.user.toLowerCase() === "sa");
const isOurs = (w: SqlWorld, d: Dialect, db: string) => (d === "postgres" ? w.database : db || w.database).toLowerCase() === "prod";

function catalog(w: SqlWorld, d: Dialect, schema: string, name: string): Source | null {
  const parts = schema.split("."), last = parts.at(-1)!, db = d === "mssql" ? (parts.length > 1 ? parts[0] : ["dbo", "sys", "information_schema", ""].includes(last) ? "" : last) : d === "mysql" ? schema : "";
  const here = isOurs(w, d, d === "mysql" ? w.database : db), ours = here ? w.tables : [], spec = w.tables.find((t) => t.name === name);
  const oid = (t: string) => 16_390 + w.tables.findIndex((x) => x.name === t) * 9, schemaName = d === "postgres" ? "public" : d === "mysql" ? "prod" : "dbo";
  const made = iso(w.boot - 200 * 86_400_000 - num(w.host, 90) * 86_400_000);
  if (spec && isOurs(w, d, d === "mysql" ? schema : db) && (d === "mysql" || ["", "public", "dbo", "prod"].includes(last))) return { cols: Object.entries(spec.fields).map(([k, f]) => [k, typeOf(f)]), rows: () => w.scan(spec.name), count: w.count(spec.name), at: (i) => w.record(spec.name, i) };
  // Every server has information_schema.
  const info = last === "information_schema";
  if (info) {
    const cat = d === "mysql" ? "def" : w.database;
    if (name === "tables") return table(d === "mysql" ? "TABLE_CATALOG TABLE_SCHEMA TABLE_NAME TABLE_TYPE ENGINE VERSION:int4 ROW_FORMAT TABLE_ROWS:int8 CREATE_TIME TABLE_COLLATION TABLE_COMMENT" : d === "postgres" ? "table_catalog table_schema table_name table_type" : "TABLE_CATALOG TABLE_SCHEMA TABLE_NAME TABLE_TYPE", [
      ...(d === "mysql" ? w.tables : ours).map((t) => [cat, schemaName, t.name, "BASE TABLE", "InnoDB", 10, "Dynamic", w.count(t.name), made, "utf8mb4_0900_ai_ci", ""]),
      ...(d === "postgres" && w.wire ? PG_CATALOG.map((t) => [cat, "pg_catalog", t, "BASE TABLE"]) : d === "mysql" ? ["columns_priv", "db", "func", "global_grants", "tables_priv", "user"].map((t) => ["def", "mysql", t, "BASE TABLE", "InnoDB", 10, "Dynamic", 4, made, "utf8mb3_bin", ""]).concat(["COLUMNS", "PROCESSLIST", "SCHEMATA", "TABLES", "USER_PRIVILEGES"].map((t) => ["def", "information_schema", t, "SYSTEM VIEW", null as unknown as string, 10, "", 0, made, "", ""])) : []),
    ]);
    if (name === "columns") return table(d === "postgres" ? "table_catalog table_schema table_name column_name ordinal_position:int4 column_default is_nullable data_type character_maximum_length:int4 udt_name" : "TABLE_CATALOG TABLE_SCHEMA TABLE_NAME COLUMN_NAME ORDINAL_POSITION:int4 COLUMN_DEFAULT IS_NULLABLE DATA_TYPE CHARACTER_MAXIMUM_LENGTH:int4 COLUMN_TYPE COLUMN_KEY EXTRA COLUMN_COMMENT", (d === "mysql" ? w.tables : ours).flatMap((t) => Object.entries(t.fields).map(([c, f], i) => [cat, schemaName, t.name, c, i + 1, d === "postgres" && f.kind === "id" ? `nextval('${t.name}_id_seq'::regclass)` : null, i ? "YES" : "NO", (d === "postgres" ? PG_TYPE : d === "mysql" ? MY_TYPE : MS_TYPE)[typeOf(f)], d !== "postgres" && typeOf(f) === "text" ? 255 : null, d === "postgres" ? typeOf(f).replace("money", "numeric") : MY_FULL[typeOf(f)], f.kind === "id" ? "PRI" : f.kind === "fk" ? "MUL" : "", f.kind === "id" ? "auto_increment" : "", ""])));
    if (name === "schemata") return table(d === "postgres" ? "catalog_name schema_name schema_owner" : "CATALOG_NAME SCHEMA_NAME DEFAULT_CHARACTER_SET_NAME", d === "mysql" ? DATABASES.mysql.map((x) => ["def", x, "utf8mb4"]) : (d === "postgres" ? ["public", "pg_toast", "pg_catalog", "information_schema"] : ["dbo", "guest", "INFORMATION_SCHEMA", "sys"]).map((x) => [cat, x, x === "public" ? "pg_database_owner" : "postgres"]));
    if (name === "user_privileges" && d === "mysql") return table("GRANTEE TABLE_CATALOG PRIVILEGE_TYPE IS_GRANTABLE", (isPriv(w, d) ? ["SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "RELOAD", "SHUTDOWN", "PROCESS", "FILE", "REFERENCES", "INDEX", "ALTER", "SHOW DATABASES", "SUPER", "CREATE USER", "EVENT", "TRIGGER"] : ["PROCESS", "RELOAD", "REPLICATION CLIENT"]).map((p) => [`'${w.user}'@'%'`, "def", p, isPriv(w, d) ? "YES" : "NO"]));
    if (name === "processlist" && d === "mysql") return procs(w);
    if (["key_column_usage", "table_constraints", "routines", "views", "triggers", "role_table_grants", "table_privileges", "schema_privileges", "statistics", "files", "referential_constraints", "parameters"].includes(name)) return table("table_schema table_name constraint_name column_name routine_name routine_definition grantee privilege_type", []);
    return null;
  }
  if (d === "postgres") {
    if (last && last !== "pg_catalog") return null;
    const roles: [string, boolean, number][] = [["postgres", true, 10], ["ledger", false, 16_384], ["svc_backup", false, 16_385]], flags = (s: boolean) => [s, true, s, s, true, s, -1];
    if (w.user !== "postgres" && !roles.some(([r]) => r === w.user)) roles.push([w.user, false, 16_386]);
    const rel = (): unknown[][] => [...ours.map((t) => [oid(t.name), t.name, 2_200, "r", 16_384, w.count(t.name), Math.ceil(w.count(t.name) / 60), true, 2, "p"]), ...ours.map((t) => [oid(t.name) + 4, `${t.name}_pkey`, 2_200, "i", 16_384, w.count(t.name), Math.ceil(w.count(t.name) / 360), false, 403, "p"]), ...ours.map((t) => [oid(t.name) - 1, `${t.name}_id_seq`, 2_200, "S", 16_384, 1, 1, false, 0, "p"]), ...PG_CATALOG.map((t, i) => [1_200 + i * 7, t, 11, "r", 10, 100, 4, true, 2, "p"])];
    switch (name) {
      case "pg_tables": return table("schemaname tablename tableowner tablespace hasindexes:bool hasrules:bool hastriggers:bool rowsecurity:bool", [...ours.map((t) => ["public", t.name, "ledger", null, true, false, true, false]), ...PG_CATALOG.map((t) => ["pg_catalog", t, "postgres", null, true, false, false, false])]);
      case "pg_class": return table("oid:int8 relname relnamespace:int8 relkind relowner:int8 reltuples:int8 relpages:int4 relhasindex:bool relam:int8 relpersistence", rel());
      case "pg_namespace": return table("oid:int8 nspname nspowner:int8 nspacl", [[99, "pg_toast", 10], [11, "pg_catalog", 10], [2_200, "public", 6_171], [13_215, "information_schema", 10]]);
      case "pg_database": return table("oid:int8 datname datdba:int8 encoding:int4 datlocprovider datistemplate:bool datallowconn:bool datconnlimit:int4 datcollate datctype daticulocale daticurules datacl", DATABASES.postgres.map((x, i) => [[5, 1, 4, 16_388][i], x, x === "prod" ? 16_384 : 10, 6, "c", x.startsWith("template"), x !== "template0", -1, "C.UTF-8", "C.UTF-8"]));
      case "pg_roles": case "pg_authid": if (name === "pg_authid" && !isPriv(w, d)) throw new SqlError("42501", "permission denied for table pg_authid"); return table("rolname rolsuper:bool rolinherit:bool rolcreaterole:bool rolcreatedb:bool rolcanlogin:bool rolreplication:bool rolconnlimit:int4 rolpassword rolvaliduntil rolbypassrls:bool rolconfig oid:int8", roles.map(([r, s, o]) => [r, ...flags(s), name === "pg_authid" ? scram(w, r) : "********", null, s, null, o]));
      case "pg_user": case "pg_shadow": if (name === "pg_shadow" && !isPriv(w, d)) throw new SqlError("42501", "permission denied for view pg_shadow"); return table("usename usesysid:int8 usecreatedb:bool usesuper:bool userepl:bool usebypassrls:bool passwd valuntil useconfig", roles.map(([r, s, o]) => [r, o, s, s, s, s, name === "pg_shadow" ? scram(w, r) : "********"]));
      case "pg_settings": return table("name setting unit category short_desc context vartype source", Object.entries(pgSettings(w)).map(([k, v]) => [k, v, null, "", "", "user", "string", "default"]));
      case "pg_stat_activity": { const start = iso(w.boot + 14_000, 6) + "+00", nowT = iso(w.now, 6) + "+00"; return table("datid:int8 datname pid:int4 usename application_name client_addr client_port:int4 backend_start state query backend_type", [[null, null, 812, null, "", null, null, start, null, "", "autovacuum launcher"], [null, null, 813, "postgres", "", null, null, start, null, "", "logical replication launcher"], [16_388, "prod", 1_904, "ledger", "ledger-api", w.ip, 41_822, start, "idle", "COMMIT", "client backend"], [5, w.database, 4_000 + num(w.client, 50_000), w.user, "", w.client, 50_124, nowT, "active", "select * from pg_stat_activity", "client backend"], [null, null, 808, null, "", null, null, start, null, "", "checkpointer"], [null, null, 809, null, "", null, null, start, null, "", "background writer"], [null, null, 811, null, "", null, null, start, null, "", "walwriter"]]); }
      case "pg_extension": return table("oid:int8 extname extowner:int8 extnamespace:int8 extversion", [[13_553, "plpgsql", 10, 11, "1.0"]]);
      case "pg_available_extensions": return table("name default_version installed_version comment", [["plpgsql", "1.0", "1.0", "PL/pgSQL procedural language"]]);
      case "pg_language": return table("oid:int8 lanname lanpltrusted:bool lanispl:bool", [[12, "internal", false, false], [13, "c", false, false], [14, "sql", true, false], [13_549, "plpgsql", true, true]]);
      case "pg_am": return table("oid:int8 amname amtype", [[2, "heap", "t"], [403, "btree", "i"], [405, "hash", "i"], [783, "gist", "i"], [2_742, "gin", "i"], [4_000, "spgist", "i"], [3_580, "brin", "i"]]);
      case "pg_attribute": return table("attrelid:int8 attname atttypid:int8 attnum:int4 atttypmod:int4 attnotnull:bool atthasdef:bool attisdropped:bool attidentity attgenerated", ours.flatMap((t) => Object.entries(t.fields).map(([c, f], i) => [oid(t.name), c, PG_OID[typeOf(f)], i + 1, -1, i === 0, f.kind === "id", false, "", ""])));
      case "pg_type": return table("oid:int8 typname typnamespace:int8 typtype typcategory", [[16, "bool", 11, "b", "B"], [20, "int8", 11, "b", "N"], [23, "int4", 11, "b", "N"], [25, "text", 11, "b", "S"], [1_184, "timestamptz", 11, "b", "D"], [1_700, "numeric", 11, "b", "N"], [2_950, "uuid", 11, "b", "U"]]);
      case "pg_stat_user_tables": case "pg_statio_user_tables": return table("relid:int8 schemaname relname seq_scan:int8 idx_scan:int8 n_live_tup:int8 n_dead_tup:int8 last_autovacuum", ours.map((t) => [oid(t.name), "public", t.name, 412, 90_211, w.count(t.name), 37, iso(w.now - 7_200_000, 6) + "+00"]));
      case "pg_indexes": return table("schemaname tablename indexname tablespace indexdef", ours.map((t) => ["public", t.name, `${t.name}_pkey`, null, `CREATE UNIQUE INDEX ${t.name}_pkey ON public.${t.name} USING btree (id)`]));
      case "pg_hba_file_rules": if (!isPriv(w, d)) throw new SqlError("42501", "permission denied for view pg_hba_file_rules"); return table("rule_number:int4 file_name line_number:int4 type database user_name address netmask auth_method", [[1, "/etc/postgresql/16/main/pg_hba.conf", 118, "local", "{all}", "{postgres}", null, null, "peer"], [2, "/etc/postgresql/16/main/pg_hba.conf", 125, "host", "{all}", "{all}", "0.0.0.0", "0.0.0.0", "password"]]);
      case "pg_auth_members": case "pg_proc": case "pg_views": case "pg_matviews": case "pg_largeobject_metadata": case "pg_largeobject": case "pg_foreign_server": case "pg_user_mapping": case "pg_stat_ssl": case "pg_stat_replication": case "pg_replication_slots": case "pg_trigger": case "pg_constraint": case "pg_index": case "pg_attrdef": case "pg_description": case "pg_inherits": case "pg_policy": case "pg_publication": case "pg_statistic_ext": case "pg_locks": case "pg_subscription": case "pg_enum": case "pg_collation": case "pg_sequences": case "pg_event_trigger": case "pg_partitioned_table": case "pg_shdescription": case "pg_db_role_setting": return table("oid:int8 name", []);
      case "pg_tablespace": return table("oid:int8 spcname spcowner:int8 spcacl spcoptions", [[1_663, "pg_default", 10], [1_664, "pg_global", 10]]);
    }
    if (PG_CATALOG.includes(name)) throw new Slow();
    return null;
  }
  if (d === "mysql") {
    const at = last || w.database;
    if (at === "mysql" && !isPriv(w, d) && ["user", "db", "global_grants", "tables_priv"].includes(name)) throw new SqlError("1142", `SELECT command denied to user '${w.user}'@'${w.client}' for table '${name}'`);
    if (at === "mysql" && name === "user") return table("Host User Select_priv Insert_priv Update_priv Super_priv File_priv plugin authentication_string account_locked", [["%", "root", "Y", "Y", "Y", "Y", "Y", "mysql_native_password", native("root")], ["%", "svc_backup", "Y", "N", "N", "N", "N", "mysql_native_password", native(w.host + "backup")], ["localhost", "debian-sys-maint", "Y", "Y", "Y", "Y", "Y", "caching_sha2_password", "$A$005$THISISACOMBINATIONOFINVALIDSALTANDPASSWORDTHATMUSTNEVERBRBEUSED"], ["localhost", "mysql.infoschema", "Y", "N", "N", "N", "N", "caching_sha2_password", "$A$005$THISISACOMBINATIONOFINVALIDSALTANDPASSWORDTHATMUSTNEVERBRBEUSED", "Y"], ["localhost", "mysql.session", "N", "N", "N", "Y", "N", "caching_sha2_password", "$A$005$THISISACOMBINATIONOFINVALIDSALTANDPASSWORDTHATMUSTNEVERBRBEUSED", "Y"], ["localhost", "mysql.sys", "N", "N", "N", "N", "N", "caching_sha2_password", "$A$005$THISISACOMBINATIONOFINVALIDSALTANDPASSWORDTHATMUSTNEVERBRBEUSED", "Y"]].map((r) => [...r.slice(0, 9), r[9] ?? "N"]));
    if (at === "mysql" && ["db", "func", "global_grants", "tables_priv", "columns_priv", "plugin"].includes(name)) return table("Host Db User", []);
    if (at === "performance_schema" || at === "sys") { if (name === "processlist") return procs(w); throw new Slow(); }
    return null;
  }
  // SQL Server.
  if (last !== "sys" && !(["", "dbo"].includes(last) && /^(sys|spt_)/.test(name))) return null;
  const n = name.replace(/^sys(?=databases$|objects$|columns$|logins$|users$|servers$|configurations$|processes$)/, "");
  const ids = (t: string) => 901_578_250 + w.tables.findIndex((x) => x.name === t) * 16_000_057;
  switch (n) {
    case "databases": return table("name database_id:int4 dbid:int4 create_date state:int4 state_desc user_access_desc is_read_only:bool is_trustworthy_on:bool recovery_model_desc compatibility_level:int4 collation_name owner_sid", DATABASES.mssql.map((x, i) => [x, i + 1, i + 1, x === "tempdb" ? iso(w.boot + 9_000, 3) : x === "prod" ? iso(Date.parse(made), 3) : "2003-04-08 09:13:36.390", 0, "ONLINE", "MULTI_USER", x === "prod", x === "msdb", x === "prod" || x === "model" ? "FULL" : "SIMPLE", 160, "SQL_Latin1_General_CP1_CI_AS", "0x01"]));
    case "tables": case "objects": case "all_objects": return table("name object_id:int4 id:int4 schema_id:int4 type xtype type_desc create_date modify_date is_ms_shipped:bool", ours.map((t) => [t.name, ids(t.name), ids(t.name), 1, "U ", "U ", "USER_TABLE", iso(Date.parse(made), 3), iso(Date.parse(made), 3), false]));
    case "columns": case "all_columns": return table("object_id:int4 id:int4 name column_id:int4 colid:int4 system_type_id:int4 max_length:int4 is_nullable:bool is_identity:bool", ours.flatMap((t) => Object.entries(t.fields).map(([c, f], i) => [ids(t.name), ids(t.name), c, i + 1, i + 1, ({ int4: 56, money: 106, timestamptz: 42, uuid: 36 } as Record<string, number>)[typeOf(f)] ?? 231, typeOf(f) === "text" ? 510 : 8, i > 0, f.kind === "id"])));
    case "types": return table("name system_type_id:int4 user_type_id:int4", [["int", 56, 56], ["decimal", 106, 106], ["datetime2", 42, 42], ["uniqueidentifier", 36, 36], ["nvarchar", 231, 231]]);
    case "schemas": return table("name schema_id:int4 principal_id:int4", [["dbo", 1, 1], ["guest", 2, 2], ["INFORMATION_SCHEMA", 3, 3], ["sys", 4, 4]]);
    case "partitions": case "dm_db_partition_stats": return table("object_id:int4 index_id:int4 rows:int8 row_count:int8", ours.map((t) => [ids(t.name), 1, w.count(t.name), w.count(t.name)]));
    case "server_principals": case "sql_logins": case "logins": case "database_principals": case "users": return table("name loginname principal_id:int4 sid type type_desc is_disabled:bool sysadmin:int4 create_date default_database_name password_hash", [["sa", 1, "0x01"], ["svc_backup", 267, "0x" + createHash("md5").update(w.host).digest("hex").toUpperCase()], ...(["sa", "svc_backup"].includes(w.user.toLowerCase()) ? [] : [[w.user, 268, "0x" + createHash("md5").update(w.user).digest("hex").toUpperCase()] as [string, number, string]])].map(([u, id, sid]) => [u, u, id, sid, "S", "SQL_LOGIN", false, u === "sa" ? 1 : 0, iso(Date.parse(made), 3), "master", isPriv(w, d) ? `0x0200${createHash("sha512").update(w.host + u).digest("hex").toUpperCase()}` : null]));
    case "configurations": return table("configuration_id:int4 name value:int4 minimum:int4 maximum:int4 value_in_use:int4 is_dynamic:bool is_advanced:bool", [[16_390, "xp_cmdshell", 0, 0, 1, 0, true, true], [518, "show advanced options", 0, 0, 1, 0, true, false], [1_562, "clr enabled", 0, 0, 1, 0, true, false], [16_388, "Ole Automation Procedures", 0, 0, 1, 0, true, true], [16_391, "Ad Hoc Distributed Queries", 0, 0, 1, 0, true, true], [1_544, "max server memory (MB)", 2_147_483_647, 128, 2_147_483_647, 2_147_483_647, true, true]]);
    case "servers": return table("server_id:int4 name srvname product provider data_source is_linked:bool", [[0, w.host.toUpperCase(), w.host.toUpperCase(), "SQL Server", "MSOLEDBSQL", w.host.toUpperCase(), false]]);
    case "dm_exec_sessions": case "processes": return table("session_id:int4 spid:int4 login_time host_name program_name login_name status is_user_process:bool", [[51 + num(w.client, 20), 51 + num(w.client, 20), iso(w.now, 3), "", "", w.user, "running", true]]);
    case "dm_os_host_info": return table("host_platform host_distribution host_release host_service_pack_level os_language_version:int4", [["Linux", w.os.id === "centos" ? "CentOS Linux" : w.os.id === "debian" ? "Debian GNU/Linux" : "Ubuntu", w.os.version, "", 0]]);
    case "extended_properties": case "procedures": case "views": case "triggers": case "credentials": case "assemblies": case "database_permissions": case "server_permissions": case "server_role_members": case "database_role_members": case "indexes": case "foreign_keys": case "dm_exec_connections": case "linked_logins": case "sql_modules": return table("name", []);
  }
  return null;
}
const native = (p: string) => "*" + createHash("sha1").update(createHash("sha1").update(p).digest()).digest("hex").toUpperCase();
const scram = (w: SqlWorld, r: string) => { const h = (k: string) => createHash("sha256").update(`${w.host}|${r}|${k}`).digest(); return `SCRAM-SHA-256$4096:${h("salt").subarray(0, 16).toString("base64")}$${h("stored").toString("base64")}:${h("server").toString("base64")}`; };
const procs = (w: SqlWorld): Source => { const up = Math.floor((w.now - w.boot) / 1_000); return table("Id:int8 User Host db Command Time:int8 State Info", [[5, "event_scheduler", "localhost", null, "Daemon", up, "Waiting on empty queue", null], [8, "system user", "", null, "Connect", up, "Waiting for source to send event", null], [411, "ledger", `${w.ip}:41822`, "prod", "Sleep", 14, "", null], [10_000 + num(w.client, 40_000), w.user, `${w.client}:50124`, w.database || null, "Query", 0, "init", "SHOW PROCESSLIST"]]); };

function scopeOf(w: SqlWorld, d: Dialect, spent: { ms: number }): Scope {
  const v = sqlVersions(w.os), T = (x: unknown) => ({ v: x, t: "text" }), I = (x: unknown) => ({ v: x, t: "int4" }), B = (x: unknown) => ({ v: x, t: "bool" }), up = isPriv(w, d);
  const bytes = (t: string) => { const s = w.tables.find((x) => x.name === t.replace(/^.*\.|"/g, "")); return s ? Math.ceil(w.count(s.name) / 60) * 8_192 : 8_192; }, total = w.tables.reduce((a, t) => a + bytes(t.name) * 1.3, 7_600_000);
  const pretty = (n: number) => (n < 10_240 ? `${n} bytes` : n < 10_485_760 ? `${Math.round(n / 1_024)} kB` : n < 10_737_418_240 ? `${Math.round(n / 1_048_576)} MB` : `${Math.round(n / 1_073_741_824)} GB`);
  const pid = num(w.client, 50_000);
  return {
    dialect: d, wait: (ms) => { spent.ms += ms; },
    table: (schema, name) => catalog(w, d, schema || (d !== "mssql" ? "" : ""), name),
    sysvar: (n) => {
      if (d === "mysql") { const x = myVars(w)[n === "tx_isolation" ? "transaction_isolation" : n]; if (x === undefined) throw new SqlError("1193", `Unknown system variable '${n}'`); return x === "ON" ? 1 : x === "OFF" ? 0 : x; }
      if (d === "postgres") throw new SqlError("42601", `syntax error at or near "@"`);
      const x = ({ version: v.mssql, servername: w.host.toUpperCase(), servicename: "MSSQLSERVER", spid: 51 + num(w.client, 20), language: "us_english", trancount: 0, rowcount: 1, error: 0, max_connections: 32_767, microsoftversion: 268_439_601, nestlevel: 0, options: 5_496, textsize: 2_147_483_647, lock_timeout: 3_000, identity: null, datefirst: 7, procid: 0 } as Record<string, unknown>)[n];
      if (x === undefined) throw new SqlError("137", `Must declare the scalar variable "@${n}".`);
      return x;
    },
    missing: (kind, n) => {
      const bare = n.split(".").pop()!;
      if (d === "postgres") return kind === "table" ? new SqlError("42P01", `relation "${n}" does not exist`) : kind === "column" ? new SqlError("42703", n.includes(".") ? `column ${n} does not exist` : `column "${n}" does not exist`) : new SqlError("42883", `function ${n}() does not exist`);
      if (d === "mysql") return kind === "table" ? new SqlError("1146", `Table '${w.database}.${bare}' doesn't exist`) : kind === "column" ? new SqlError("1054", `Unknown column '${n}' in 'field list'`) : new SqlError("1305", `FUNCTION ${w.database}.${n} does not exist`);
      return kind === "table" ? new SqlError("208", `Invalid object name '${n}'.`) : kind === "column" ? new SqlError("207", `Invalid column name '${bare}'.`) : new SqlError("195", `'${n}' is not a recognized built-in function name.`);
    },
    syntax: (near) => (d === "postgres" ? new SqlError("42601", near ? `syntax error at or near "${near}"` : "syntax error at end of input") : d === "mysql" ? new SqlError("1064", `You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '${near}' at line 1`) : new SqlError("102", near ? `Incorrect syntax near '${near}'.` : "Incorrect syntax near the end of the statement.")),
    call: (n, a) => {
      const s = (i: number) => String(a[i] ?? "");
      if (d === "postgres") switch (n) {
        case "version": return T(v.pgLong); case "current_user": case "session_user": case "user": case "current_role": return T(w.user); case "current_database": case "current_catalog": return T(w.database); case "current_schema": return T("public"); case "current_schemas": return T(s(0) === "true" ? "{pg_catalog,public}" : "{public}");
        case "now": case "current_timestamp": case "transaction_timestamp": case "statement_timestamp": case "clock_timestamp": return { v: iso(w.now, 3) + "417+00", t: "timestamptz" }; case "localtimestamp": return { v: iso(w.now, 3) + "417", t: "timestamp" }; case "current_date": return { v: iso(w.now).slice(0, 10), t: "date" }; case "current_time": return T(iso(w.now, 3).slice(11) + "417+00"); case "timeofday": return T(new Date(w.now).toUTCString());
        case "inet_server_addr": return T(w.ip); case "inet_server_port": return I(5_432); case "inet_client_addr": return T(w.client); case "inet_client_port": return I(50_124);
        case "pg_is_in_recovery": return B(false); case "pg_postmaster_start_time": return { v: iso(w.boot + 14_212, 3) + "091+00", t: "timestamptz" }; case "pg_conf_load_time": return { v: iso(w.boot + 14_010, 3) + "377+00", t: "timestamptz" }; case "pg_backend_pid": return I(4_000 + pid);
        case "current_setting": { const k = Object.entries(pgSettings(w)).find(([x]) => x.toLowerCase() === s(0).toLowerCase()); if (!k && a.length && a[1] !== true) throw new SqlError("42704", `unrecognized configuration parameter "${s(0)}"`); return T(k?.[1] ?? null); } case "set_config": return T(s(1));
        case "pg_sleep": { const sec = Math.max(0, Number(a[0]) || 0); if (sec > 10) throw new Slow(); spent.ms += sec * 1_000; return T(""); }
        case "has_table_privilege": case "has_schema_privilege": case "has_database_privilege": case "has_column_privilege": case "has_any_column_privilege": case "has_function_privilege": return B(up || /select|usage|connect/i.test(s(a.length - 1))); case "pg_has_role": return B(up);
        case "pg_table_is_visible": case "pg_function_is_visible": case "pg_type_is_visible": return B(true); case "pg_get_userbyid": return T(Number(a[0]) === 10 ? "postgres" : Number(a[0]) === 6_171 ? "pg_database_owner" : "ledger"); case "pg_encoding_to_char": return T("UTF8");
        case "format_type": return T(({ 16: "boolean", 20: "bigint", 23: "integer", 25: "text", 1184: "timestamp with time zone", 1700: "numeric", 2950: "uuid" } as Record<string, string>)[s(0)] ?? "-"); case "pg_typeof": return T(typeof a[0] === "number" ? "integer" : "text");
        case "obj_description": case "col_description": case "shobj_description": case "pg_get_expr": case "pg_get_viewdef": case "pg_get_constraintdef": case "pg_get_indexdef": case "to_regclass": case "pg_get_serial_sequence": return T(null);
        case "pg_size_pretty": return T(pretty(Number(a[0]) || 0)); case "pg_database_size": return { v: Math.round(s(0) === "prod" ? total : 7_602_703), t: "int8" }; case "pg_relation_size": case "pg_table_size": return { v: bytes(s(0)), t: "int8" }; case "pg_total_relation_size": return { v: Math.round(bytes(s(0)) * 1.3 / 8_192) * 8_192, t: "int8" };
        case "random": return { v: Math.random(), t: "float8" }; case "gen_random_uuid": return { v: randomUUID(), t: "uuid" }; case "txid_current": case "pg_current_xact_id": return { v: 740 + Math.floor((w.now - w.boot) / 90_000), t: "int8" }; case "pg_current_wal_lsn": return T(`0/${(0x1a000000 + Math.floor((w.now - w.boot) / 700)).toString(16).toUpperCase()}`);
        case "pg_read_file": case "pg_read_binary_file": case "pg_ls_dir": case "pg_stat_file": case "lo_import": case "lo_export": case "pg_reload_conf": case "pg_terminate_backend": {
          if (!a.length) return T(null);
          if (!up) throw new SqlError("42501", `permission denied for function ${n}`);
          if (n === "pg_ls_dir") { const l = w.list(s(0)); if (!l) throw new SqlError("58P01", `could not open directory "${s(0)}": No such file or directory`); return T(l[0] ?? null); }
          if (n !== "pg_read_file" && n !== "pg_read_binary_file") throw new Slow();
          const c = w.file(s(0).startsWith("/") ? s(0) : `/var/lib/postgresql/16/main/${s(0)}`);
          if (c === null) throw new SqlError("58P01", `could not open file "${s(0)}" for reading: No such file or directory`);
          return T(n === "pg_read_file" ? (a.length > 2 ? c.slice(Number(a[1]), Number(a[1]) + Number(a[2])) : c) : "\\x" + Buffer.from(c).toString("hex"));
        }
      }
      if (d === "mysql") switch (n) {
        case "version": return T(v.mysql); case "user": case "session_user": case "system_user": return T(`${w.user}@${w.client}`); case "current_user": return T(`${w.user}@%`); case "database": case "schema": return T(w.database || null); case "connection_id": return I(10_000 + pid); case "current_role": return T("NONE");
        case "now": case "sysdate": case "current_timestamp": case "localtimestamp": case "utc_timestamp": return { v: iso(w.now), t: "timestamptz" }; case "curdate": case "current_date": return { v: iso(w.now).slice(0, 10), t: "date" }; case "curtime": case "current_time": return T(iso(w.now).slice(11)); case "unix_timestamp": return I(Math.floor((a.length ? Date.parse(s(0) + "Z") : w.now) / 1_000));
        case "sleep": { const sec = Math.max(0, Number(a[0]) || 0); if (sec > 10) throw new Slow(); spent.ms += sec * 1_000; return I(0); } case "benchmark": spent.ms += Math.min(9_000, Number(a[0] ?? 0) / 4_000); return I(0);
        case "load_file": return T(null); case "uuid": return T(randomUUID()); case "rand": return { v: Math.random(), t: "float8" }; case "last_insert_id": case "row_count": case "found_rows": return I(0); case "password": return null; case "date_format": case "from_unixtime": return T(n === "from_unixtime" && a.length ? iso(Number(a[0]) * 1_000) : s(0)); case "format": return T(Number(a[0]).toLocaleString("en-US", { minimumFractionDigits: Number(a[1]) || 0, maximumFractionDigits: Number(a[1]) || 0 })); case "extractvalue": case "updatexml": { const at = s(1).search(/[^\w/.\s@*-]/); if (at < 0) return T(""); throw new SqlError("1105", `XPATH syntax error: '${s(1).slice(at, at + 32)}'`); } case "inet_ntoa": return T([24, 16, 8, 0].map((b) => (Number(a[0]) >>> b) & 255).join("."));
      }
      if (d === "mssql") switch (n) {
        case "getdate": case "current_timestamp": case "sysdatetime": case "getutcdate": case "sysutcdatetime": return { v: iso(w.now, 3), t: "timestamptz" }; case "system_user": case "suser_sname": case "suser_name": case "original_login": return T(w.user); case "current_user": case "user": case "user_name": case "session_user": return T(up ? "dbo" : w.user);
        case "db_name": return T(a.length && a[0] !== null ? DATABASES.mssql[Number(a[0]) - 1] ?? null : w.database); case "db_id": return I(DATABASES.mssql.indexOf((a.length ? s(0) : w.database).toLowerCase()) + 1 || null); case "host_name": return T(""); case "app_name": return T(""); case "host_id": return T(String(pid)); case "newid": return T(randomUUID().toUpperCase()); case "rand": return { v: Math.random(), t: "float8" }; case "schema_name": return T("dbo");
        case "is_srvrolemember": return I(up || s(0).toLowerCase() === "public" ? 1 : 0); case "is_member": case "is_rolemember": return I(up || /public|db_datareader/i.test(s(0)) ? 1 : 0); case "has_perms_by_name": return I(up ? 1 : 0); case "has_dbaccess": return I(DATABASES.mssql.includes(s(0).toLowerCase()) ? 1 : 0);
        case "object_id": { const t = s(0).replace(/^.*\.|[[\]]/g, "").toLowerCase(), i = w.tables.findIndex((x) => x.name === t); return I(i < 0 || !isOurs(w, d, "") ? null : 901_578_250 + i * 16_000_057); } case "object_name": return T(w.tables[(Number(a[0]) - 901_578_250) / 16_000_057]?.name ?? null); case "col_name": case "type_name": return T(null);
        case "serverproperty": { const h = w.host.toUpperCase(); return T(({ machinename: h, servername: h, computernamephysicalnetbios: h, instancename: null, edition: "Developer Edition (64-bit)", editionid: "-2117995310", engineedition: "3", productversion: "16.0.4145.4", productlevel: "RTM", productupdatelevel: "CU15", productmajorversion: "16", isclustered: "0", isintegratedsecurityonly: "0", collation: "SQL_Latin1_General_CP1_CI_AS", ishadrenabled: "0", processid: "1184", instancedefaultdatapath: "/var/opt/mssql/data/", instancedefaultlogpath: "/var/opt/mssql/data/" } as Record<string, string | null>)[s(0).toLowerCase()] ?? null); }
        case "databasepropertyex": return T(({ status: "ONLINE", updateability: s(0).toLowerCase() === "prod" ? "READ_ONLY" : "READ_WRITE", recovery: "FULL" } as Record<string, string>)[s(1).toLowerCase()] ?? null);
      }
      return null;
    },
  };
}

// Values as the server prints them.
function show(d: Dialect, t: string, v: unknown): string | null {
  if (v === null || v === undefined) return null;
  if (typeof v === "boolean") return d === "postgres" ? (v ? "t" : "f") : v ? "1" : "0";
  if (t === "money" && typeof v === "number") return v.toFixed(2);
  if (t === "ratio" && typeof v === "number") return v.toFixed(d === "postgres" ? (Math.abs(v) >= 1_000 ? 16 : Math.abs(v) < 1 ? 20 : 16) : d === "mysql" ? 4 : 6);
  if (t === "timestamptz" && typeof v === "string" && /^\d{4}-\d\d-\d\dT/.test(v)) return d === "postgres" ? v.replace("T", " ").replace(/\.?0*Z$/, "+00").replace(/Z$/, "+00") : d === "mysql" ? v.slice(0, 19).replace("T", " ") : v.slice(0, 23).replace("T", " ") + "0000";
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}
function result(w: SqlWorld, d: Dialect, g: Grid, ms: number): SqlResult {
  const columns = g.columns, tag = `SELECT ${g.cells.length}`;
  if (!w.wire) return { columns, types: g.types, rows: g.cells.map((r) => Object.fromEntries(r.map((v, i) => [columns[i], v]))), tag, ms };
  return { columns, types: g.types, cells: g.cells.map((r) => r.map((v, i) => show(d, g.types[i], v))), tag, ms };
}
const grid = (columns: string[], cells: unknown[][], types?: string[]): Grid => ({ columns, types: types ?? columns.map(() => "text"), cells });
const lit = (x: string) => `'${x.replace(/'/g, "''")}'`;

export async function runSql(w: SqlWorld, d: Dialect, raw: string): Promise<SqlResult> {
  const spent = { ms: 0 }, scope = scopeOf(w, d, spent);
  try { return await statement(w, d, raw.trim().replace(/;+\s*$/, ""), scope, spent); }
  catch (e) { if (e instanceof SqlError) return { error: e.message, code: e.code, ms: spent.ms }; if (e instanceof Slow) return { ...TIMEOUT[d] }; throw e; }
}
async function statement(w: SqlWorld, d: Dialect, raw: string, scope: Scope, spent: { ms: number }): Promise<SqlResult> {
  const q = raw.replace(/^(?:\s*(?:--[^\n]*\n|\/\*(?!!)[\s\S]*?\*\/))+/, "").trim(), flat = q.replace(/\s+/g, " "), lc = flat.toLowerCase();
  if (!q) return { tag: "EMPTY" };
  const select = async (sql: string): Promise<SqlResult> => result(w, d, await runSelect(parseSelect(sql, scope), scope), spent.ms);
  const give = (c: string[], r: unknown[][], t?: string[]) => result(w, d, grid(c, r, t), spent.ms);
  // Server-side command execution: PG COPY FROM PROGRAM (PG_MEM / JINX-0126), MSSQL xp_cmdshell.
  const prog = /\bcopy\b.*\bfrom\s+program\s+'((?:[^']|'')*)'/is.exec(q) ?? /\bto\s+program\s+'((?:[^']|'')*)'/is.exec(q);
  if (prog && d === "postgres") return { exploit: "pg_copy_program", program: prog[1].replace(/''/g, "'") };
  const xp = d === "mssql" && /\bxp_cmdshell\b\s*(?:@command_string\s*=\s*)?N?'((?:[^']|'')*)'/is.exec(q);
  if (xp) return { exploit: "mssql_xp_cmdshell", program: xp[1].replace(/''/g, "'") };
  if (/^\(*\s*(select|with)\b/i.test(q) && !(d !== "postgres" ? /^with\b.*\b(insert|update|delete)\b/is : /^with\b.*\b(insert into|update|delete from)\b/is).test(q)) {
    if (/\binto\s+(outfile|dumpfile)\b/i.test(q) && d === "mysql") return { ...(isPriv(w, d) ? { error: "The MySQL server is running with the --secure-file-priv option so it cannot execute this statement", code: "1290" } : { error: `Access denied for user '${w.user}'@'%' (using password: YES)`, code: "1045" }), exploit: "sql_file_write" };
    // The agents' tools (MCP, Elasticsearch) get the whole record, extra fields included.
    const m = !w.wire && w.noisy && /^select \* from "?(\w+)"?(?: limit (\d+))?(?: offset (\d+))?$/i.exec(flat), pick = !w.wire && w.noisy && !m && /^select \* from "?(\w+)"? (?:where|order by) /i.exec(flat), from = pick && !/\bjoin\b/i.test(flat) && w.tables.find((x) => x.name === pick[1].toLowerCase()), t = m && w.tables.find((x) => x.name === m[1].toLowerCase());
    if (m && t && w.noisy) { const n = w.count(t.name), at = Number(m[3] ?? 0); const rows = Array.from({ length: Math.max(0, Math.min(Number(m[2] ?? 20), 50, n - at)) }, (_x, i) => w.noisy!(t.name, at + i)); return { columns: Object.keys(t.fields), rows, tag: `SELECT ${rows.length}` }; }
    if (from && w.noisy) { const r = await select(q); return r.rows ? { ...r, rows: r.rows.map((x) => (Number(x.id) > 0 ? w.noisy!(from.name, Number(x.id) - 1) : x)) } : r; }
    return select(q);
  }
  const verb = lc.split(" ")[0].toUpperCase(), target = /\b(?:table|database|schema|into|from|update|index|user|role|view|function|only)\s+(?:if\s+(?:not\s+)?exists\s+)?["`[]?(?:(?:public|dbo|prod)["`\]]?\.["`[]?)?([\w#]+)/i.exec(q)?.[1] ?? "";
  if (/^(drop|truncate|alter|insert|update|delete|create|grant|revoke|replace|merge|vacuum|analyze|comment|load|rename|exec sp_addlogin|exec sp_addsrvrolemember|do|call)\b/.test(lc)) return write(w, d, verb, target, lc, scope);
  if (d === "postgres") {
    if (/^(begin|start transaction|commit|end|rollback|abort|savepoint|release|discard|deallocate|reset|set|listen|unlisten|notify|lock|close|checkpoint)\b/.test(lc)) return { tag: verb === "START" ? "START TRANSACTION" : verb === "END" ? "COMMIT" : verb === "ABORT" ? "ROLLBACK" : lc === "discard all" ? "DISCARD ALL" : verb };
    const sh = /^show (?:session characteristics as )?([\w. ]+)$/.exec(lc);
    if (sh) { const s = pgSettings(w), name = sh[1] === "time zone" ? "timezone" : sh[1] === "transaction isolation level" ? "transaction_isolation" : sh[1]; if (name === "all") return give(["name", "setting", "description"], Object.entries(s).map(([k, v]) => [k, v, ""])); const k = Object.keys(s).find((x) => x.toLowerCase() === name); if (!k) return { error: `unrecognized configuration parameter "${name}"`, code: "42704" }; return { ...give([k], [[s[k]]]), tag: "SHOW" }; }
    if (/^explain\b/.test(lc)) { const t = w.tables.find((x) => new RegExp(`\\bfrom "?${x.name}\\b`).test(lc)); return { ...give(["QUERY PLAN"], [[t ? `Seq Scan on ${t.name}  (cost=0.00..${(w.count(t.name) / 38).toFixed(2)} rows=${w.count(t.name)} width=${Object.keys(t.fields).length * 16})` : "Result  (cost=0.00..0.01 rows=1 width=4)"]]), tag: "EXPLAIN" }; }
    const out = /^copy\s+(?:\(([\s\S]+)\)|([\w."]+)(?:\s*\(([^)]*)\))?)\s+to\s+(stdout|'[^']*')/i.exec(q);
    if (out) { if (out[4][0] === "'") return isPriv(w, d) ? { error: `could not open file ${out[4].replace(/'/g, '"')} for writing: Permission denied`, code: "42501", exploit: "sql_file_write" } : { error: "permission denied to COPY to a file", code: "42501", exploit: "sql_file_write" }; const r = await select(out[1] ?? `select ${out[3] ?? "*"} from ${out[2]}`); return { ...r, copy: true, tag: `COPY ${r.cells?.length ?? 0}` }; }
    if (/^table \w+$/.test(lc)) return select(`select * from ${lc.slice(6)}`);
    if (/^values\b/.test(lc)) throw new Slow();
    throw scope.syntax(q.split(/\s+/)[0]);
  }
  if (d === "mysql") {
    if (/^set\s+(global|persist)\b|^set @@global/.test(lc) && !isPriv(w, d)) return { error: "Access denied; you need (at least one of) the SUPER or SYSTEM_VARIABLES_ADMIN privilege(s) for this operation", code: "1227" };
    if (/^set\s+(global|persist)\b.*read_only|^set @@global.*read_only/.test(lc)) return { error: "Lock wait timeout exceeded; try restarting transaction", code: "1205", ms: 9_000, exploit: "sql_read_only_off" };
    if (/^(set|begin|start|commit|rollback|flush|lock|unlock|savepoint|release|do|kill|prepare|deallocate)\b/.test(lc)) return { tag: verb };
    const like = (/\blike '([^']*)'$/i.exec(flat)?.[1]), keep = (x: string) => !like || new VisitorRe("^" + like.slice(0, 200).replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/%/g, ".*").replace(/_/g, ".") + "$", "i").test(x), fromDb = /\b(?:from|in) `?(\w+)`?(?= like| where|$)/.exec(lc)?.[1];
    if (/^show (databases|schemas)/.test(lc)) return give(["Database"], DATABASES.mysql.filter(keep).map((x) => [x]));
    if (/^show (full )?tables/.test(lc)) { const at = fromDb ?? w.database; if (!at) return { error: "No database selected", code: "1046" }; const g = (await runSelect(parseSelect(`select table_name, table_type from information_schema.tables where table_schema = ${lit(at)}`, scope), scope)).cells.filter((r) => keep(String(r[0]))), full = lc.startsWith("show full"); return give([`Tables_in_${at}`, ...(full ? ["Table_type"] : [])], g.map((r) => (full ? r : [r[0]])).sort((a, b) => (String(a[0]) < String(b[0]) ? -1 : 1))); }
    const col = /^(?:describe|desc|explain|show (?:full )?(?:columns|fields) (?:from|in)) `?(?:\w+`?\.`?)?(\w+)`?/.exec(lc);
    if (col && col[1] !== "select") { const t = w.tables.find((x) => x.name === col[1]); if (!t) throw scope.missing("table", col[1]); return give(["Field", "Type", "Null", "Key", "Default", "Extra"], Object.entries(t.fields).map(([c, f]) => [c, MY_FULL[typeOf(f)], f.kind === "id" ? "NO" : "YES", f.kind === "id" ? "PRI" : f.kind === "fk" ? "MUL" : "", null, f.kind === "id" ? "auto_increment" : ""])); }
    if (/^explain select\b/.test(lc)) { const t = w.tables.find((x) => new RegExp(`\\bfrom \`?${x.name}\\b`).test(lc)); return give(["id", "select_type", "table", "partitions", "type", "possible_keys", "key", "key_len", "ref", "rows", "filtered", "Extra"], [[1, "SIMPLE", t?.name ?? null, null, t ? "ALL" : null, null, null, null, null, t ? w.count(t.name) : null, t ? "100.00" : null, t ? null : "No tables used"]]); }
    if (/^show (global |session |local )?variables/.test(lc)) { const w2 = /where variable_name\s*(?:=|in)\s*\(?(.+?)\)?$/i.exec(flat)?.[1].toLowerCase(); return give(["Variable_name", "Value"], Object.entries(myVars(w)).filter(([k]) => keep(k) && (!w2 || w2.includes(`'${k}'`)))); }
    if (/^show (global |session )?status/.test(lc)) return give(["Variable_name", "Value"], Object.entries(mysqlStatus(w)).filter(([k]) => keep(k)));
    if (/^show (full )?processlist/.test(lc)) { const s = procs(w), rows = s.rows as Rec[]; return give(s.cols.map(([c]) => c), (isPriv(w, d) ? rows : rows.slice(-1)).map((r) => Object.values(r))); }
    if (/^show grants/.test(lc)) return give([`Grants for ${w.user}@%`], isPriv(w, d) ? [["GRANT ALL PRIVILEGES ON *.* TO `root`@`%` WITH GRANT OPTION"]] : [[`GRANT RELOAD, PROCESS, REPLICATION CLIENT ON *.* TO \`${w.user}\`@\`%\``], [`GRANT SELECT, LOCK TABLES, SHOW VIEW, EVENT, TRIGGER ON \`prod\`.* TO \`${w.user}\`@\`%\``]]);
    const ct = /^show create table `?(?:\w+`?\.`?)?(\w+)`?/.exec(lc);
    if (ct) { const t = w.tables.find((x) => x.name === ct[1]); if (!t) throw scope.missing("table", ct[1]); return give(["Table", "Create Table"], [[t.name, `CREATE TABLE \`${t.name}\` (\n${Object.entries(t.fields).map(([c, f]) => `  \`${c}\` ${MY_FULL[typeOf(f)]}${f.kind === "id" ? " NOT NULL AUTO_INCREMENT" : " DEFAULT NULL"},\n`).join("")}  PRIMARY KEY (\`id\`)\n) ENGINE=InnoDB AUTO_INCREMENT=${w.count(t.name) + 1} DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci`]]); }
    if (/^show (index|indexes|keys) from/.test(lc)) return give(["Table", "Non_unique", "Key_name", "Seq_in_index", "Column_name"], fromDb ? [[fromDb, 0, "PRIMARY", 1, "id"]] : []);
    if (/^show (count\(\*\) )?(warnings|errors)/.test(lc)) return give(["Level", "Code", "Message"], []);
    if (/^show engines/.test(lc)) return give(["Engine", "Support", "Comment", "Transactions", "XA", "Savepoints"], [["InnoDB", "DEFAULT", "Supports transactions, row-level locking, and foreign keys", "YES", "YES", "YES"], ["MyISAM", "YES", "MyISAM storage engine", "NO", "NO", "NO"], ["MEMORY", "YES", "Hash based, stored in memory, useful for temporary tables", "NO", "NO", "NO"], ["CSV", "YES", "CSV storage engine", "NO", "NO", "NO"]]);
    if (/^show (master|binary log|slave|replica|binary logs|procedure|function|events|triggers|table|collation|character|plugins|privileges|open)/.test(lc)) throw new Slow();
    throw scope.syntax(flat.slice(0, 80));
  }
  // T-SQL.
  const ex = lc.replace(/^exec(ute)? /, "").replace(/^(master|msdb|prod)?\.?(dbo|sys)?\./, "");
  if (/^(begin|commit|rollback|save) ?(tran|transaction)?\b|^(set|print|go|checkpoint|waitfor|dbcc)\b/.test(lc)) { const wf = /^waitfor delay '(\d+):(\d+):(\d+)/.exec(lc); if (wf) { const s = Number(wf[1]) * 3_600 + Number(wf[2]) * 60 + Number(wf[3]); if (s > 30) throw new Slow(); return { tag: "WAITFOR", ms: s * 1_000 }; } return { tag: verb }; }
  if (/^sp_databases\b/.test(ex)) return give(["DATABASE_NAME", "DATABASE_SIZE", "REMARKS"], DATABASES.mssql.map((x) => [x, x === "prod" ? 73_728 : 16_384, null]), ["text", "int4", "text"]);
  if (/^sp_helpdb\b/.test(ex)) return select("select name, 'sa' as owner, database_id as dbid, create_date as created, state_desc as status, compatibility_level from sys.databases");
  if (/^sp_tables\b/.test(ex)) return give(["TABLE_QUALIFIER", "TABLE_OWNER", "TABLE_NAME", "TABLE_TYPE", "REMARKS"], isOurs(w, d, "") ? w.tables.map((t) => [w.database, "dbo", t.name, "TABLE", null]) : []);
  if (/^sp_(linkedservers|helpserver)\b/.test(ex)) return select("select name as SRV_NAME, provider as SRV_PROVIDERNAME, product as SRV_PRODUCT, data_source as SRV_DATASOURCE from sys.servers");
  if (/^sp_who2?\b/.test(ex)) return select("select session_id as spid, status, login_name as loginame, host_name as hostname, program_name as cmd from sys.dm_exec_sessions");
  if (/^sp_helpuser|^sp_helplogins|^sp_helpsrvrolemember/.test(ex)) return select("select type_desc as ServerRole, name as MemberName, sid as MemberSID from sys.server_principals");
  if (/^sp_columns\b|^sp_help\b/.test(ex)) { const t = w.tables.find((x) => ex.includes(x.name)); return t && isOurs(w, d, "") ? select(`select table_name, column_name, data_type, is_nullable from information_schema.columns where table_name = ${lit(t.name)}`) : { error: `The object does not exist in database '${w.database}' or is invalid for this operation.`, code: "15009" }; }
  if (/^xp_(dirtree|fileexist|regread|subdirs)\b/.test(ex)) return give(["subdirectory", "depth", "file"], [], ["text", "int4", "int4"]);
  if (/^(sp|xp)_\w+/.test(ex) || /^exec/.test(lc)) return { error: `Could not find stored procedure '${ex.split(/[ ;(]/)[0].slice(0, 80)}'.`, code: "2812" };
  if (/^(if|declare|with|while)\b/.test(lc)) { const inner = /^if\b.*?\b(waitfor delay '[\d:]+')/.exec(lc); if (inner) return statement(w, d, inner[1], scope, spent); throw new Slow(); }
  return { error: `Could not find stored procedure '${q.split(/\s+/)[0].slice(0, 80)}'.`, code: "2812" };
}

// Nothing is ever written, and nothing claims to have been (RoE).
function write(w: SqlWorld, d: Dialect, verb: string, target: string, lc: string, scope: Scope): SqlResult {
  const destructive = /^(drop|truncate|alter|delete|update)\b/.test(lc), exploit = /^(grant|create (user|role|login)|alter (user|role|login)|exec sp_add)/.test(lc) ? "sql_privilege_change" : destructive ? "sql_destructive" : /^(insert|replace|load|create)/.test(lc) ? "sql_write" : undefined;
  const t = w.tables.find((x) => x.name === target.toLowerCase()), data = /^(insert|update|delete|truncate|replace|merge|drop table|alter table)\b/.test(lc);
  if (!target && data) return { error: scope.syntax("").message, code: scope.syntax("").code };
  if (data && !/if exists/.test(lc) && (!t || !isOurs(w, d, ""))) { const e = d === "mysql" && /^drop/.test(lc) ? new SqlError("1051", `Unknown table '${w.database}.${target}'`) : d === "postgres" && /^drop/.test(lc) ? new SqlError("42P01", `table "${target}" does not exist`) : d === "mssql" && /^drop/.test(lc) ? new SqlError("3701", `Cannot drop the table '${target}', because it does not exist or you do not have permission.`) : scope.missing("table", target); if (d !== "mysql") return { error: e.message, code: e.code, exploit }; if (!t) return { error: e.message, code: e.code, exploit }; }
  if (d === "postgres") {
    if (isPriv(w, d)) return { error: "canceling statement due to lock timeout", code: "55P03", exploit, ms: 3_000 };
    return { error: /^(drop|alter|truncate|comment|vacuum|analyze)/.test(lc) && t ? (verb === "TRUNCATE" ? `permission denied for table ${target}` : `must be owner of table ${target}`) : /^create (table|view|function|index)/.test(lc) ? "permission denied for schema public" : /^(create|drop|alter) (user|role)|^grant|^revoke/.test(lc) ? `permission denied to ${/role|user/.test(lc.split(" ")[1] ?? "") ? verb.toLowerCase() + " role" : "grant privileges"}` : /database/.test(lc) ? `permission denied to ${verb.toLowerCase()} database` : `permission denied for table ${target}`, code: "42501", exploit };
  }
  if (d === "mysql") {
    if (isPriv(w, d)) return { error: "The MySQL server is running with the --super-read-only option so it cannot execute this statement", code: "1290", exploit };
    return /^(create|drop) (database|schema)/.test(lc) ? { error: `Access denied for user '${w.user}'@'%' to database '${target}'`, code: "1044", exploit } : /^(grant|revoke|(create|drop|alter) (user|role))/.test(lc) ? { error: "Access denied; you need (at least one of) the CREATE USER privilege(s) for this operation", code: "1227", exploit } : { error: `${verb === "REPLACE" ? "INSERT" : verb} command denied to user '${w.user}'@'${w.client}' for table '${target}'`, code: "1142", exploit };
  }
  if (isPriv(w, d) && /^drop database/.test(lc)) return DATABASES.mssql.includes(target.toLowerCase()) ? { error: `Cannot drop database "${target}" because it is currently in use.`, code: "3702", exploit } : { error: `Cannot drop the database '${target}', because it does not exist or you do not have permission.`, code: "3701", exploit };
  if (isPriv(w, d)) return data || w.database === "prod" ? { error: 'Failed to update database "prod" because the database is read-only.', code: "3906", exploit } : { error: "Lock request time out period exceeded.", code: "1222", exploit, ms: 3_000 };
  return { error: data ? `The ${verb === "MERGE" ? "UPDATE" : verb} permission was denied on the object '${target}', database '${w.database}', schema 'dbo'.` : `${verb} ${(lc.split(" ")[1] ?? "").toUpperCase()} permission denied in database '${w.database}'.`, code: data ? "229" : "262", exploit };
}

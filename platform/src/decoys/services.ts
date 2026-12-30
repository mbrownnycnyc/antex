// One factory for every decoy service kind that needs nothing beyond the decoy context (fleet.ts adds the
// SSH host key and the HTTP decoy's edge). engage = deceive mode (open service, engine-backed world);
// otherwise observe mode (the same protocol, locked: everyone is refused).
import { createServer as createTcp, type Server as TcpServer } from "node:net";
import type { Server as HttpServer } from "node:http";
import { ftpDecoy, mcpDecoy, redisDecoy, type DeepCtx } from "./deep.ts";
import { pgDecoy } from "./pg.ts";
import { mysqlDecoy } from "./mysql.ts";
import { mssqlDecoy } from "./mssql.ts";
import { dockerDecoy, elasticDecoy, jenkinsDecoy, langflowDecoy, s3Decoy, tomcatDecoy } from "./webapps.ts";
import { smbDecoy } from "./smb.ts";
import { rdpDecoy } from "./rdp.ts";

export const DEFAULT_PORTS: Record<string, number> = {
  ssh: 22, smb: 445, rdp: 3389, mssql: 1433, postgres: 5432, mysql: 3306, redis: 6379, elasticsearch: 9200, s3: 9000, docker: 2375,
  ftp: 21, mcp: 8931, http: 80, jenkins: 8080, tomcat: 8081, langflow: 7860,
};

export async function buildDecoy(kind: string, ctx: DeepCtx, o: { engage: boolean; secret: string }): Promise<TcpServer | HttpServer> {
  const mode = { engage: o.engage };
  switch (kind) {
    case "redis": return createTcp(redisDecoy(ctx, mode));
    case "ftp": return createTcp(ftpDecoy(ctx, mode));
    case "mcp": return mcpDecoy(ctx, mode);
    case "postgres": return createTcp(pgDecoy(ctx, mode));
    case "mysql": return createTcp(mysqlDecoy(ctx, mode));
    case "mssql": return createTcp(mssqlDecoy(ctx, mode));
    case "elasticsearch": return elasticDecoy(ctx, mode);
    case "s3": return s3Decoy(ctx, mode);
    case "docker": return dockerDecoy(ctx, mode);
    case "jenkins": return jenkinsDecoy(ctx, mode);
    case "tomcat": return tomcatDecoy(ctx, mode);
    case "langflow": return langflowDecoy(ctx, mode);
    case "smb": return createTcp(smbDecoy(ctx, mode));
    case "rdp": return createTcp(rdpDecoy(ctx, mode, o.secret));
  }
  throw new Error(`unknown decoy service ${kind}`);
}

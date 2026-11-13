import { createHash, createHmac } from "node:crypto";

/**
 * Minimal S3-compatible store for generated report files. Same signing
 * approach as the worker's artifact store (fetch + AWS Signature V4, no
 * SDK dependency): the API writes the rendered report once at generation
 * time and serves those exact bytes on download, so a downloaded report
 * always matches the checksum recorded on its row.
 *
 * Configuration comes from the same MINIO_* environment the worker uses;
 * when object storage is not configured the store is undefined and
 * downloads fall back to a deterministic re-render.
 */
export class ReportObjectStore {
  private readonly region: string;

  private constructor(
    private readonly config: { endpoint: string; bucket: string; accessKey: string; secretKey: string; region?: string },
  ) {
    this.region = config.region ?? "us-east-1";
  }

  static fromEnv(env: NodeJS.ProcessEnv = process.env): ReportObjectStore | undefined {
    const endpoint = env.MINIO_ENDPOINT;
    const accessKey = env.MINIO_ACCESS_KEY ?? env.MINIO_ROOT_USER;
    const secretKey = env.MINIO_SECRET_KEY ?? env.MINIO_ROOT_PASSWORD;
    if (!endpoint || !accessKey || !secretKey) return undefined;
    return new ReportObjectStore({
      endpoint,
      accessKey,
      secretKey,
      bucket: env.MINIO_BUCKET ?? "zerosweep-artifacts",
      region: env.MINIO_REGION ?? "us-east-1",
    });
  }

  private async request(method: "PUT" | "GET", key: string, body?: Buffer, contentType?: string): Promise<Response> {
    const url = new URL(`${this.config.endpoint.replace(/\/$/, "")}/${this.config.bucket}/${key.split("/").map(encodeURIComponent).join("/")}`);
    const payloadHash = createHash("sha256").update(body ?? "").digest("hex");
    const now = new Date();
    const amzDate = now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
    const dateStamp = amzDate.slice(0, 8);
    const headers: Record<string, string> = {
      host: url.host,
      "x-amz-content-sha256": payloadHash,
      "x-amz-date": amzDate,
      ...(contentType ? { "content-type": contentType } : {}),
    };
    const signedHeaders = Object.keys(headers).sort().join(";");
    const canonicalHeaders = Object.keys(headers).sort().map((h) => `${h}:${headers[h]!.trim()}\n`).join("");
    const canonicalRequest = [method, url.pathname, "", canonicalHeaders, signedHeaders, payloadHash].join("\n");
    const scope = `${dateStamp}/${this.region}/s3/aws4_request`;
    const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, createHash("sha256").update(canonicalRequest).digest("hex")].join("\n");
    const kDate = createHmac("sha256", `AWS4${this.config.secretKey}`).update(dateStamp, "utf8").digest();
    const kRegion = createHmac("sha256", kDate).update(this.region, "utf8").digest();
    const kService = createHmac("sha256", kRegion).update("s3", "utf8").digest();
    const kSigning = createHmac("sha256", kService).update("aws4_request", "utf8").digest();
    const signature = createHmac("sha256", kSigning).update(stringToSign, "utf8").digest("hex");
    headers.authorization = `AWS4-HMAC-SHA256 Credential=${this.config.accessKey}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
    return fetch(url, { method, headers, body: body ? new Uint8Array(body) : undefined });
  }

  async put(key: string, body: Buffer, contentType: string): Promise<void> {
    const res = await this.request("PUT", key, body, contentType);
    if (!res.ok) throw new Error(`report store PUT failed: ${res.status} ${(await res.text()).slice(0, 200)}`);
  }

  async get(key: string): Promise<{ bytes: Buffer; contentType: string | null } | undefined> {
    const res = await this.request("GET", key);
    if (res.status === 404) return undefined;
    if (!res.ok) throw new Error(`report store GET failed: ${res.status}`);
    return { bytes: Buffer.from(await res.arrayBuffer()), contentType: res.headers.get("content-type") };
  }
}

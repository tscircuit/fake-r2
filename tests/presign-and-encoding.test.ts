import { afterEach, expect, test } from "bun:test";
import { GetObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import { R2Server } from "lib/index";

let server: R2Server | undefined;

afterEach(async () => {
  await server?.stop();
  server = undefined;
});

test("decodes percent-encoded object keys for custom presigned URLs and storage lookups", async () => {
  server = new R2Server();
  await server.start();

  server.createBucketApiKey("uploads");
  const key = "folder/my file #1.txt";
  const putUrl = server.createPresignedPutUrl("uploads", key);

  const putResponse = await fetch(putUrl, {
    method: "PUT",
    headers: { "content-type": "text/plain" },
    body: "spaced content",
  });
  expect(putResponse.status).toBe(201);

  const stored = await server.getObject("uploads", key);
  expect(stored).toBeDefined();
  expect(new TextDecoder().decode(stored?.body)).toBe("spaced content");

  const getUrl = server.createPresignedGetUrl("uploads", key);
  const getResponse = await fetch(getUrl);
  expect(getResponse.status).toBe(200);
  expect(await getResponse.text()).toBe("spaced content");
});

test("rejects tampered and wrong-method custom presigned URLs even on open buckets", async () => {
  server = new R2Server();
  await server.start();

  await server.putObject("open", "secret.txt", "classified", "text/plain");
  const getUrl = new URL(server.createPresignedGetUrl("open", "secret.txt"));

  const tampered = new URL(getUrl.toString());
  tampered.searchParams.set("signature", "0".repeat(64));
  expect((await fetch(tampered)).status).toBe(401);

  const wrongMethod = await fetch(getUrl, {
    method: "PUT",
    body: "overwritten",
  });
  expect(wrongMethod.status).toBe(401);
});

test("rejects tampered AWS SigV4 presigned URLs even on open buckets", async () => {
  server = new R2Server();
  await server.start();
  await server.putObject("sdk", "file.txt", "original", "text/plain");

  const credentials = server.createAwsCredentials({ region: "us-east-1" });
  const client = new S3Client({
    region: credentials.region,
    credentials: {
      accessKeyId: credentials.accessKeyId,
      secretAccessKey: credentials.secretAccessKey,
    },
    endpoint: server.url,
    forcePathStyle: true,
  });

  const signedUrl = new URL(
    await getSignedUrl(
      client,
      new GetObjectCommand({ Bucket: "sdk", Key: "file.txt" }),
      { expiresIn: 60 },
    ),
  );

  // Tamper signature
  const tampered = new URL(signedUrl.toString());
  tampered.searchParams.set("X-Amz-Signature", "0".repeat(64));
  expect((await fetch(tampered)).status).toBe(401);

  // Valid AWS presigned URL still succeeds
  const validRes = await fetch(signedUrl);
  expect(validRes.status).toBe(200);
  expect(await validRes.text()).toBe("original");
});

test("returns 400 Bad Request for malformed percent-encoding in object paths", async () => {
  server = new R2Server();
  await server.start();
  server.createBucket("open");

  const res = await fetch(`${server.url}/buckets/open/objects/%E0%A4%A`);
  expect(res.status).toBe(400);
});

test("putObject clones caller Uint8Array so external mutations do not corrupt stored data", async () => {
  server = new R2Server();
  await server.start();

  const bytes = new Uint8Array([1, 2, 3, 4]);
  await server.putObject("manual", "bin.dat", bytes);
  bytes[0] = 99;

  const stored = await server.getObject("manual", "bin.dat");
  expect(Array.from(stored?.body ?? [])).toEqual([1, 2, 3, 4]);
});

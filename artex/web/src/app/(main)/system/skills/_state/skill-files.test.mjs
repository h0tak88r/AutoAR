import assert from "node:assert/strict";
import test from "node:test";

process.env.NEXT_PUBLIC_MOCK = "0";
const { api } = await import("@/lib/api");
const { mockHandle } = await import("@/lib/mock/handler");

test("skill file requests carry the whole file name", async (t) => {
  let sent;
  t.mock.method(globalThis, "fetch", async (url, init) => {
    sent = {
      url: new URL(url, "https://fixture.invalid"),
      method: init?.method ?? "GET",
      body: init?.body && JSON.parse(init.body),
    };
    return Response.json({});
  });
  const calls = {
    PUT: [(f) => api.createSkillFile("demo", f), (f) => api.writeSkillFile("demo", f, "text")],
    GET: [(f) => api.readSkillFile("demo", f)],
    DELETE: [(f) => api.deleteSkillPath("demo", f)],
  };
  for (const file of ["SKILL.md", "invoice#1.txt", "invoice?1.txt", "docs#1/50% off?.txt", "笔记/été a+b.md"]) {
    for (const [method, sends] of Object.entries(calls)) {
      for (const send of sends) {
        await send(file);
        assert.equal(sent.method, method);
        assert.equal(sent.url.search + sent.url.hash, "");
        const prefix = "/hunt/api/skills/demo/files/";
        assert.ok(sent.url.pathname.startsWith(prefix));
        const segments = sent.url.pathname.slice(prefix.length).split("/");
        assert.deepEqual(segments.map(decodeURIComponent), file.split("/"));
      }
    }
    // Without the flag the server would replace an existing file with an empty one.
    await api.createSkillFile("demo", file);
    assert.deepEqual(sent.body, { content: "", create: true });
  }
});

const mock = (method, path, body) => mockHandle(method, path, body && JSON.stringify(body));
const mockFile = (method, file, body) => mock(method, `/skills/api-recon/files/${file}`, body);
const create = { content: "", create: true };
const longest = `${`${"é".repeat(63)}/`.repeat(4)}name`; // 512 bytes
const refused = (status, message) => ({ name: "ApiError", status, message });

// The page reads the files from the list of skills, so both lists must agree.
async function mockFiles(skill = "api-recon") {
  const { files } = await mock("GET", `/skills/${skill}/files`);
  const { skills } = await mock("GET", "/skills");
  assert.deepEqual(skills.find(({ name }) => name === skill).files, files);
  return files;
}

test("the mock creates a skill file once and lists it, like the server", async () => {
  const before = await mockFiles();
  assert.deepEqual(before, ["SKILL.md", "scripts/", "scripts/enum.py"]);
  const attempts = await Promise.allSettled(Array.from({ length: 16 }, () => mockFile("PUT", "notes.txt", create)));
  const failed = attempts.filter(({ status }) => status === "rejected");
  assert.equal(failed.length, 15);
  for (const { reason } of failed) assert.equal(`${reason.status} ${reason.message}`, "409 file already exists");
  await assert.rejects(mockFile("PUT", "notes.txt", create), refused(409, "file already exists"));
  assert.deepEqual(await mockFiles(), ["SKILL.md", "notes.txt", "scripts/", "scripts/enum.py"]);

  // Each skill has its own files.
  assert.deepEqual(await mockFiles("playwright-cli"), ["SKILL.md"]);
  await mock("PUT", "/skills/playwright-cli/files/notes.txt", create);

  await mockFile("DELETE", "notes.txt");
  assert.deepEqual(await mockFiles(), before);
  assert.deepEqual(await mockFiles("playwright-cli"), ["SKILL.md", "notes.txt"]);
  await mockFile("PUT", "notes.txt", create);
  await mockFile("DELETE", "notes.txt");
});

test("the mock saves, reads and deletes the skill files it keeps", async () => {
  const before = await mockFiles();
  const name = "docs/a%20%2B1.txt"; // "docs/a +1.txt"
  await mockFile("PUT", name, create);
  assert.deepEqual(await mockFile("GET", name), { content: "", file: "docs/a +1.txt" });
  await mockFile("PUT", name, { content: "saved" });
  await assert.rejects(mockFile("PUT", name, create), refused(409, "file already exists"));
  assert.equal((await mockFile("GET", name)).content, "saved");
  assert.deepEqual(await mockFiles(), ["SKILL.md", "docs/", "docs/a +1.txt", "scripts/", "scripts/enum.py"]);

  const makeFolder = (path) => mock("POST", "/skills/api-recon/dirs", { path });
  const noFolder = refused(409, "a file exists where a folder is needed");
  await assert.rejects(mockFile("PUT", "docs", create), refused(409, "file already exists"));
  await assert.rejects(mockFile("PUT", "SKILL.md/note.txt", create), noFolder);
  await assert.rejects(makeFolder("SKILL.md/a"), noFolder);
  assert.deepEqual(await makeFolder("docs/empty"), { dir: "docs/empty" });
  assert.ok((await mockFiles()).includes("docs/empty/"));
  await assert.rejects(mockFile("PUT", "SKILL.md", create), refused(409, "file already exists"));
  await assert.rejects(makeFolder("SKILL.md"), noFolder);

  await mockFile("PUT", "new/deep/a.txt", create);
  await makeFolder("new/deep");
  await assert.rejects(mockFile("PUT", "new/deep/a.txt/b", create), noFolder);
  await mockFile("DELETE", "new/deep/a.txt");
  assert.deepEqual(
    (await mockFiles()).filter((file) => file.startsWith("new")),
    ["new/", "new/deep/"],
  );
  await mockFile("DELETE", "new");

  await mockFile("PUT", "docs.txt", create);
  const files = await mockFiles();
  assert.ok(files.indexOf("docs/empty/") < files.indexOf("docs.txt")); // a folder and its content come first
  await mockFile("DELETE", "docs"); // a folder goes with everything in it, and nothing else
  assert.deepEqual(await mockFiles(), ["SKILL.md", "docs.txt", "scripts/", "scripts/enum.py"]);
  await mockFile("DELETE", "docs.txt");
  assert.deepEqual(await mockFiles(), before);
  await assert.rejects(mockFile("GET", name), refused(404, "file not found"));
  await assert.rejects(mockFile("DELETE", name), refused(404, "not found"));
  await assert.rejects(mock("PUT", "/skills/nope/files/a.txt", create), refused(404, "skill not found"));
});

test("the mock refuses characters in names that the server refuses", async () => {
  const before = await mockFiles();
  const names = {
    "invoice#1.txt": "illegal character '#'",
    "invoice?1.txt": "illegal character '?'",
    "50%.txt": "illegal character '%'",
    "a\\b.txt": "illegal character '\\\\'",
    "v1..2.txt": "'..' not allowed",
    "a\u00a0b.txt": "illegal character '\\u00a0'",
    "a\u200bb.txt": "illegal character '\\u200b'",
    "a\u001bb.txt": "illegal character '\\x1b'",
    [`${longest}a`]: "empty or too long",
  };
  const refusals = Object.entries(names).flatMap(([name, message]) => {
    const invalid = refused(400, `invalid path: ${message}`);
    const path = encodeURIComponent(name);
    return [
      assert.rejects(mockFile("PUT", path, create), invalid),
      assert.rejects(mockFile("GET", path), invalid),
      assert.rejects(mockFile("DELETE", path), invalid),
      assert.rejects(mock("POST", "/skills/api-recon/dirs", { path: name }), invalid),
    ];
  });
  await Promise.all(refusals);
  await assert.rejects(mock("POST", "/skills/api-recon/dirs", { path: "./" }), refused(400, "invalid path"));
  const text = { content: "text", create: true };
  await assert.rejects(mockFile("PUT", "a.txt", text), { status: 400, message: /^create makes an empty file/ });
  assert.deepEqual(await mockFiles(), before);
});

test("the mock treats ./a and a as the same path, up to the length that the server allows", async () => {
  const before = await mockFiles();
  await assert.rejects(mockFile("PUT", "./SKILL.md", create), refused(409, "file already exists"));
  assert.deepEqual(await mock("POST", "/skills/api-recon/dirs", { path: "./docs/./a/" }), { dir: "docs/a" });
  await mockFile("PUT", "docs/./b.txt", { content: "saved" });
  assert.deepEqual(await mockFile("GET", "./docs/b.txt"), { content: "saved", file: "docs/b.txt" });
  assert.deepEqual(await mockFile("DELETE", "./docs"), { deleted: "docs" });

  await mockFile("PUT", encodeURIComponent(longest), create);
  assert.ok((await mockFiles()).includes(longest));
  await mockFile("DELETE", encodeURIComponent(longest.split("/")[0]));
  assert.deepEqual(await mockFiles(), before);
});

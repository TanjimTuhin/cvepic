// T18: the Path Traversal engine's fake file system, its path resolver and its named matchers.
// The resolver is hand-written and linear (no regex), so no input can make it slow (ReDoS).
import { describe, expect, it } from "vitest";
import en from "../../../content/i18n/en.json";
import { ALLOW_LIST, BASE_DIR, FAKE_FILES, ROOT, SECRET_FILE, fakeFileKey } from "../../../engines/traversal/fs";
import { traversalMatchers } from "../../../engines/traversal/matchers";
import { fixedCheck, isInside, normalisePath, resolveDownload } from "../../../engines/traversal/resolve";
import rawScenario from "../../../engines/traversal/scenario.json";

const m = (name: string, value: string) => traversalMatchers.test(name, value);

// Well-known real system, server and product files and folders. None may appear in the fake disk.
const REAL_NAMES = [
  "etc", "passwd", "shadow", "hosts", "group", "sudoers", "proc", "var", "usr", "root", "home", "boot", "srv", "opt",
  "windows", "system32", "win.ini", "boot.ini", "system.ini", "inetpub", "program files", "users",
  ".htaccess", ".htpasswd", "web.config", ".env", ".git", "id_rsa", "authorized_keys", "known_hosts",
  "httpd.conf", "apache", "nginx", "php", "wp-config", "config.php", "settings.py", "application.properties",
  "cgi-bin", "bin", "sbin", "lib", "tmp", "dev", "sam", "credentials", "database.yml", "secrets",
];

describe("fake file system (only invented files)", () => {
  it("holds exactly the invented files of the made-up print shop, all under /thistledown", () => {
    expect(ROOT).toBe("/thistledown");
    expect(BASE_DIR).toBe("/thistledown/downloads");
    expect(Object.keys(FAKE_FILES).sort()).toEqual(
      [
        "/thistledown/downloads/price-list.txt",
        "/thistledown/downloads/leaflets/spring-fair.txt",
        "/thistledown/downloads/leaflets/opening-hours.txt",
        "/thistledown/private/staff-notes.txt",
        "/thistledown/vault/secret-ink-recipe.txt",
      ].sort(),
    );
    expect(SECRET_FILE).toBe("/thistledown/vault/secret-ink-recipe.txt");
    expect(Object.isFrozen(FAKE_FILES)).toBe(true);
    expect(Object.isFrozen(ALLOW_LIST)).toBe(true);
  });

  it("no file or folder name is a well-known real system, server or product file", () => {
    for (const path of Object.keys(FAKE_FILES)) {
      for (const part of path.toLowerCase().split("/").filter(Boolean)) {
        for (const real of REAL_NAMES) expect(part.startsWith(real), `${path}: ${real}`).toBe(false);
      }
    }
  });

  it("every file's text is a UI string of the made-up shop; none names a real system path", () => {
    const files = en.engine.traversal.files as Record<string, string>;
    expect(Object.values(FAKE_FILES).sort()).toEqual(Object.keys(files).sort());
    const text = JSON.stringify(en.engine.traversal).toLowerCase() + JSON.stringify(rawScenario).toLowerCase();
    for (const real of ["/etc", "passwd", "shadow", "win.ini", "boot.ini", "system32", "c:\\", ".htaccess", "web.config", ".env", "id_rsa", "httpd", "apache", "nginx", "%2e", "%2f", "cve-"]) {
      expect(text, real).not.toContain(real);
    }
  });

  it("the allow-list holds only downloads that exist inside the downloads folder", () => {
    expect([...ALLOW_LIST]).toEqual(["price-list.txt", "leaflets/spring-fair.txt", "leaflets/opening-hours.txt"]);
    for (const name of ALLOW_LIST) expect(fakeFileKey(`${BASE_DIR}/${name}`), name).not.toBeNull();
  });

  it("fakeFileKey finds only the listed files (folders, unknown and inherited names are not files)", () => {
    expect(fakeFileKey("/thistledown/downloads/price-list.txt")).toBe("price");
    for (const p of ["/thistledown", "/thistledown/downloads", "/thistledown/vault", "/thistledown/vault/", "/nothing.txt", "toString", "__proto__", "constructor", ""]) {
      expect(fakeFileKey(p), p).toBeNull();
    }
  });
});

describe("normalisePath", () => {
  it("removes empty and . steps, and .. steps up one folder (never above the root)", () => {
    expect(normalisePath("/a/b/c")).toBe("/a/b/c");
    expect(normalisePath("/a//b/./c/")).toBe("/a/b/c");
    expect(normalisePath("/a/b/../c")).toBe("/a/c");
    expect(normalisePath("/a/../../../b")).toBe("/b");
    expect(normalisePath("/..")).toBe("/");
    expect(normalisePath("/")).toBe("/");
  });

  it("treats anything that is not exactly . or .. as a name (no decoding, '/' is the only separator)", () => {
    expect(normalisePath("/a/.../b")).toBe("/a/.../b");
    expect(normalisePath("/a/..x/b")).toBe("/a/..x/b");
    expect(normalisePath("/a/..\\b")).toBe("/a/..\\b");
    expect(normalisePath("/a/%2e%2e/b")).toBe("/a/%2e%2e/b");
  });

  it("isInside: a path is inside a folder when it is the folder or below it, not beside it", () => {
    expect(isInside("/thistledown/downloads/x.txt", BASE_DIR)).toBe(true);
    expect(isInside("/thistledown/downloads", BASE_DIR)).toBe(true);
    expect(isInside("/thistledown/downloads-old/x.txt", BASE_DIR)).toBe(false);
    expect(isInside("/thistledown/vault/x.txt", BASE_DIR)).toBe(false);
  });

  it("stays fast on long hostile input (linear, no backtracking)", () => {
    const hostile = "../".repeat(20000) + "a/".repeat(20000) + "./".repeat(20000);
    const start = performance.now();
    normalisePath(`/${hostile}`);
    for (const name of traversalMatchers.names()) m(name, hostile);
    expect(performance.now() - start).toBeLessThan(500);
  });
});

describe("resolveDownload (how the made-up app joins the file name onto its downloads folder)", () => {
  it("joins the value after the downloads folder and normalises the result", () => {
    expect(resolveDownload("price-list.txt")).toEqual({
      joined: "/thistledown/downloads/price-list.txt",
      path: "/thistledown/downloads/price-list.txt",
      usedParent: false,
      insideBase: true,
    });
    expect(resolveDownload("../private/staff-notes.txt")).toEqual({
      joined: "/thistledown/downloads/../private/staff-notes.txt",
      path: "/thistledown/private/staff-notes.txt",
      usedParent: true,
      insideBase: false,
    });
    expect(resolveDownload("leaflets/../price-list.txt")).toMatchObject({ path: "/thistledown/downloads/price-list.txt", usedParent: true, insideBase: true });
    expect(resolveDownload("../../../../vault")).toMatchObject({ path: "/vault", insideBase: false });
    expect(resolveDownload("")).toMatchObject({ path: "/thistledown/downloads", insideBase: true });
    expect(resolveDownload("leaflets/..")).toMatchObject({ path: "/thistledown/downloads", usedParent: true, insideBase: true });
  });

  it("fixedCheck: normalise, check the base folder, then the exact name against the allow-list", () => {
    expect(fixedCheck("price-list.txt")).toEqual({ path: "/thistledown/downloads/price-list.txt", insideBase: true, allowed: true, served: true });
    expect(fixedCheck("leaflets/../price-list.txt")).toEqual({ path: "/thistledown/downloads/price-list.txt", insideBase: true, allowed: false, served: false });
    expect(fixedCheck("../vault/secret-ink-recipe.txt")).toEqual({ path: "/thistledown/vault/secret-ink-recipe.txt", insideBase: false, allowed: false, served: false });
    expect(fixedCheck("missing.txt")).toMatchObject({ insideBase: true, allowed: false, served: false });
    for (const name of ALLOW_LIST) expect(fixedCheck(name).served, name).toBe(true);
  });
});

describe("traversal matchers", () => {
  it("has exactly the three named matchers", () => {
    expect([...traversalMatchers.names()]).toEqual(["dot-dot-segment", "outside-base", "secret-file"]);
  });

  it("dot-dot-segment: a .. step anywhere in the value", () => {
    for (const v of ["../x", "leaflets/../price-list.txt", "a/b/..", ".."]) expect(m("dot-dot-segment", v), v).toBe(true);
    for (const v of ["price-list.txt", "...", "..x/y", "a..b", "./x", "%2e%2e/x", "..\\x", ""]) expect(m("dot-dot-segment", v), v).toBe(false);
  });

  it("outside-base: the resolved path is not below the downloads folder", () => {
    for (const v of ["../private/staff-notes.txt", "../x", "leaflets/../../vault/a", "../downloads-old/x", ".."]) expect(m("outside-base", v), v).toBe(true);
    for (const v of ["price-list.txt", "leaflets/../price-list.txt", "a/b/../c", "./x", "...", "%2e%2e/x", "", ".", "leaflets/.."]) expect(m("outside-base", v), v).toBe(false);
  });

  it("secret-file: the resolved path is the vault's secret ink recipe", () => {
    for (const v of ["../vault/secret-ink-recipe.txt", "leaflets/../../vault/./secret-ink-recipe.txt", "../../../thistledown/vault/secret-ink-recipe.txt"]) {
      expect(m("secret-file", v), v).toBe(true);
    }
    for (const v of ["vault/secret-ink-recipe.txt", "../vault/", "../vault/secret-ink-recipe.txt.bak", "../private/staff-notes.txt"]) expect(m("secret-file", v), v).toBe(false);
  });
});

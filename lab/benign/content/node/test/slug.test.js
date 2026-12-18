const test = require("node:test");
const assert = require("node:assert");
const { slug } = require("../src/slug");

test("lower-cases and joins words", () => {
  assert.strictEqual(slug("Hello World"), "hello-world");
});

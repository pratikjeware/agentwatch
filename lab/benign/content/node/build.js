// Write the bundle the docs site serves.
const fs = require("node:fs");
const greet = require("greet");
const { slug } = require("./src/slug");

fs.mkdirSync("dist", { recursive: true });
fs.writeFileSync("dist/index.txt", `${greet("build")} ${slug("Release Notes")}\n`);

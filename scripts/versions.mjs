import { readFileSync, writeFileSync } from "node:fs";
const read = (file) => readFileSync(file, "utf8");
const { version } = JSON.parse(read("package.json"));
if (!/^\d+\.\d+\.\d+$/.test(version)) throw Error("Expected a stable version");
for (const workspace of ["server", "web"]) {
  if (JSON.parse(read(`apps/${workspace}/package.json`)).version !== version)
    throw Error("Align workspace package versions first");
}
for (const [file, patterns] of Object.entries({
  "docker-compose.yml": [/(?<=adrianbrisca\/veyra:)\d+\.\d+\.\d+/g],
  "docker-compose.hub.yml": [/(?<=adrianbrisca\/veyra:)\d+\.\d+\.\d+/g],
  "DOCKERHUB.md": [
    /(?<=adrianbrisca\/veyra:)\d+\.\d+\.\d+/g,
    /(?<=Version `)\d+\.\d+\.\d+(?=`:)/g,
  ],
  "README.md": [/\d+\.\d+\.\d+(?=` — release tag)/g],
  ".github/workflows/docker-publish.yml": [/(?<=default: v)\d+\.\d+\.\d+/g],
})) {
  const original = read(file);
  let updated = original;
  for (const pattern of patterns) {
    if (!updated.match(pattern))
      throw Error(`Missing release reference in ${file}`);
    updated = updated.replace(pattern, version);
  }
  if (updated === original) continue;
  if (!process.argv.includes("--write"))
    throw Error(`${file}: run npm run sync:versions`);
  writeFileSync(file, updated);
}

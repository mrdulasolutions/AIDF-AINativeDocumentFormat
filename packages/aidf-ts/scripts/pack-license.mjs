import { copyFileSync } from "node:fs";

for (const name of ["LICENSE", "NOTICE"]) {
  copyFileSync(new URL("../../../" + name, import.meta.url), new URL("../dist/" + name, import.meta.url));
}

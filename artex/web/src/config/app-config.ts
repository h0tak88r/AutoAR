import { t } from "@/i18n";

import packageJson from "../../package.json";

export const APP_CONFIG = {
  name: "AutoAR Hunt",
  version: packageJson.version,
  engineUrl: "https://github.com/BaaRai/ARTEX",
  sourceUrl: "https://github.com/h0tak88r/AutoAR",
  meta: {
    title: "AutoAR Hunt",
    description: t("Hunt pages of AutoAR"),
  },
};

import type { BaseLayoutProps } from "fumadocs-ui/layouts/shared";
import { appName, basePath, repoUrl } from "./shared";

export function baseOptions(): BaseLayoutProps {
  return {
    nav: {
      title: (
        <>
          <img src={`${basePath}/logo.png`} alt="" width={26} height={26} />
          {appName}
        </>
      ),
    },
    githubUrl: repoUrl,
  };
}

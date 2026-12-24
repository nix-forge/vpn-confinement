import type { BaseLayoutProps } from "fumadocs-ui/layouts/shared";
import { appName, basePath, repoUrl } from "./shared";

export function baseOptions(): BaseLayoutProps {
  return {
    nav: {
      title: (
        <>
          <img src={`${basePath}/icon.svg`} alt="" width={30} height={30} />
          <span className="heading text-lg">{appName}</span>
        </>
      ),
    },
    githubUrl: repoUrl,
  };
}

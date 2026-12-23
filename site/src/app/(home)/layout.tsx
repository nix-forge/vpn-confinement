import { HomeLayout } from "fumadocs-ui/layouts/home";
import { baseOptions } from "@/lib/layout.shared";

export default function Layout({ children }: LayoutProps<"/">) {
  return (
    <HomeLayout
      {...baseOptions()}
      links={[
        { text: "Quick start", url: "/docs/quick-start" },
        { text: "Recipes", url: "/docs/recipes/qbittorrent" },
        { text: "Options", url: "/docs/reference/options" },
      ]}
    >
      {children}
    </HomeLayout>
  );
}

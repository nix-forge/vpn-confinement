import Link from "next/link";

export default function NotFound() {
  return (
    <main className="mx-auto flex max-w-xl flex-1 flex-col justify-center gap-4 px-6 py-24">
      <h1 className="font-display text-4xl font-bold">
        This page does not exist
      </h1>
      <p className="text-fd-muted-foreground">
        It may have moved when the documentation was reorganized. Start from the{" "}
        <Link className="link" href="/docs">
          introduction
        </Link>{" "}
        or the{" "}
        <Link className="link" href="/docs/reference/options">
          options reference
        </Link>
        .
      </p>
    </main>
  );
}

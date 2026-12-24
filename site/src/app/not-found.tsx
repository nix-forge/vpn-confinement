import Link from "next/link";
import { WyrmTail } from "@/components/wyrm";

export default function NotFound() {
  return (
    <main className="mx-auto flex max-w-xl flex-1 flex-col justify-center gap-4 px-6 py-24">
      <svg
        className="w-40"
        viewBox="1150 440 170 196"
        data-tunnel="up"
        aria-hidden="true"
      >
        <WyrmTail id="missing" />
      </svg>
      <h1 className="heading text-4xl">This page went down a hole</h1>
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

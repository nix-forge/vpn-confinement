"use client";

import { useEffect, useRef, useState } from "react";
import { packetPath, swallow, type Tunnel, Wyrm, WyrmTail } from "./wyrm";

const captions: Record<Tunnel, string> = {
  up: "qBittorrent's traffic has one way out.",
  down: "Its traffic waits. Nothing gets out.",
};

/** The project's promise in one picture: drop the tunnel and see. */
export function TunnelDemo() {
  const [tunnel, setTunnel] = useState<Tunnel>("up");
  const svg = useRef<SVGSVGElement>(null);

  // The neck swells for each packet, on the clock of the packet animation.
  useEffect(() => {
    const root = svg.current!;
    const packet = root.querySelector(".wyrm-packet")!;
    const body = root.querySelector('[data-swell="body"]')!;
    const belly = root.querySelector('[data-swell="belly"]')!;
    const animation = packet.getAnimations()[0];
    if (tunnel === "down" || !animation) return;

    let frame = 0;
    const draw = () => {
      const shape = swallow((Number(animation.currentTime) % 1200) / 1200);
      body.setAttribute("d", shape.body);
      belly.setAttribute("d", shape.belly);
      frame = requestAnimationFrame(draw);
    };
    const observer = new IntersectionObserver(([entry]) => {
      cancelAnimationFrame(frame);
      if (entry!.isIntersecting) draw();
    });
    observer.observe(root);
    return () => {
      observer.disconnect();
      cancelAnimationFrame(frame);
      body.removeAttribute("d");
      belly.removeAttribute("d");
    };
  }, [tunnel]);

  // The eye follows the pointer.
  useEffect(() => {
    const pupil = svg.current!.querySelector<SVGGElement>(".wyrm-pupil")!;
    const look = (event: PointerEvent) => {
      const box = pupil.getBoundingClientRect();
      const x = event.clientX - box.x - box.width / 2;
      const y = event.clientY - box.y - box.height / 2;
      const distance = Math.hypot(x, y) || 1;
      const reach = Math.min(15, distance / 12) / distance;
      pupil.style.transform = `translate(${x * reach + 4}px, ${y * reach}px)`;
    };
    addEventListener("pointermove", look);
    return () => removeEventListener("pointermove", look);
  }, []);

  return (
    <figure className="not-prose relative" data-tunnel={tunnel}>
      <p className="tunnel-status sm:absolute sm:top-0 sm:left-0">
        <svg viewBox="0 0 20 20" aria-hidden="true">
          <path
            d={tunnel === "up" ? "M4 10.5l4 4 8-9" : "M5 5l10 10M15 5L5 15"}
          />
        </svg>
        Tunnel {tunnel}
      </p>
      <svg
        ref={svg}
        className="block w-full"
        viewBox="508 64 806 584"
        aria-hidden="true"
      >
        <WyrmTail id="demo" />
        <Wyrm id="demo">
          {(tunnel === "up" ? [0, 1, 2] : [0, 1, 2, 3]).map((n) => (
            <rect
              key={n}
              className="wyrm-packet"
              x="-17"
              y="-17"
              width="34"
              height="34"
              rx="9"
              style={
                {
                  offsetPath: `path("${packetPath}")`,
                  "--n": n,
                } as React.CSSProperties
              }
            />
          ))}
        </Wyrm>
        <g transform="translate(548 500)">
          <rect className="wyrm-service" width="172" height="60" rx="30" />
          <text x="86" y="37">
            qBittorrent
          </text>
        </g>
      </svg>
      <figcaption className="mt-5 flex flex-col items-start gap-x-5 gap-y-3 sm:flex-row sm:items-center">
        <button
          type="button"
          className="button button-plain min-w-44 justify-center"
          onClick={() => setTunnel(tunnel === "up" ? "down" : "up")}
        >
          {tunnel === "up" ? "Drop the tunnel" : "Bring it back"}
        </button>
        <span aria-live="polite">{captions[tunnel]}</span>
      </figcaption>
    </figure>
  );
}

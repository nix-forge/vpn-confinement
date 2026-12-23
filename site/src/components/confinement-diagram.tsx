"use client";

import { useState } from "react";

const captions = {
  up: "qBittorrent reaches the Internet only through the tunnel. Jellyfin uses your normal connection.",
  down: "qBittorrent has no other way out, so its traffic stops. Jellyfin is not affected.",
};

/** The project's promise in one picture: switch the tunnel off and see. */
export function ConfinementDiagram() {
  const [tunnel, setTunnel] = useState<keyof typeof captions>("up");

  return (
    <figure className="diagram not-prose" data-tunnel={tunnel}>
      <div className="diagram-switch" role="group" aria-label="Tunnel state">
        {(["up", "down"] as const).map((state) => (
          <button
            key={state}
            type="button"
            aria-pressed={tunnel === state}
            onClick={() => setTunnel(state)}
          >
            Tunnel {state}
          </button>
        ))}
      </div>
      <svg viewBox="0 0 440 300" aria-hidden="true">
        <rect className="host" x="4" y="4" width="258" height="292" rx="10" />
        <text className="label" x="20" y="28">
          Your NixOS host
        </text>
        <rect className="netns" x="20" y="44" width="226" height="118" rx="8" />
        <text className="label netns-label" x="34" y="67">
          VPN namespace
        </text>

        <path className="flow tunnel" d="M142 116 H190 M232 116 H316" />
        <path className="flow tunnel" d="M373 138 V206" />
        <path className="flow direct" d="M142 228 H316" />
        <g className="stop">
          <path d="M268 105 L290 127 M290 105 L268 127" />
        </g>

        <rect
          className="node confined"
          x="34"
          y="94"
          width="108"
          height="44"
          rx="6"
        />
        <text className="name" x="88" y="121">
          qBittorrent
        </text>
        <rect
          className="node confined"
          x="190"
          y="100"
          width="42"
          height="32"
          rx="6"
        />
        <text className="name" x="211" y="121">
          wg0
        </text>
        <rect className="node" x="34" y="206" width="108" height="44" rx="6" />
        <text className="name" x="88" y="233">
          Jellyfin
        </text>
        <g className="server">
          <rect
            className="node confined"
            x="316"
            y="94"
            width="114"
            height="44"
            rx="6"
          />
          <text className="name" x="373" y="121">
            VPN server
          </text>
        </g>
        <rect className="node" x="316" y="206" width="114" height="44" rx="6" />
        <text className="name" x="373" y="233">
          Internet
        </text>
      </svg>
      <figcaption aria-live="polite">{captions[tunnel]}</figcaption>
    </figure>
  );
}

// The wyrm is one tube, `width` wide: out of a hole, round one bend, then the
// head. The mouth is a cut in its end, and the belly is as wide as the lower jaw.
const width = 150;
const neckX = 1000;
const headY = 235;
const groundY = 610;
const bend = 118;
const hingeX = 838;
const noseX = 628;
const top = headY - width / 2;
const bottom = headY + width / 2;
const cut = headY + 22;
const jaw = bottom - cut;
const jawY = cut + jaw / 2;
const bendX = neckX - bend;
const bendY = headY + bend;
const bellyBend = bend - width / 2 + jaw / 2;

export type Tunnel = "up" | "down";

/** From the service into the mouth. */
export const packetPath = `M628 500C525 470 505 330 ${noseX + 12} ${cut + 51}C${noseX + 62} ${cut + 43} ${hingeX - 93} ${cut + 28} ${hingeX - 38} ${cut + 9}`;

const body = `M${hingeX} ${headY}H${bendX}A${bend} ${bend} 0 0 1 ${neckX} ${bendY}V670`;
const belly = `M${hingeX} ${jawY}H${bendX}A${bellyBend} ${bellyBend} 0 0 1 ${neckX - width / 2 + jaw / 2} ${bendY}V670`;
const upperJaw = `M${hingeX + 6} ${top}H${noseX + 78}C${noseX + 60} ${top} ${noseX + 62} ${top - 14} ${noseX + 40} ${top - 14}C${noseX + 10} ${top - 14} ${noseX} ${top + 14} ${noseX} ${top + 44}C${noseX} ${cut - 16} ${noseX + 16} ${cut} ${noseX + 42} ${cut}H${hingeX + 6}Z`;
const lowerJaw = `M${hingeX} ${cut}H${noseX + 56}a${jaw / 2} ${jaw / 2} 0 0 0 0 ${jaw}H${hingeX}a${jaw / 2} ${jaw / 2} 0 0 0 0-${jaw}Z`;
const throat = `M${hingeX + 4} ${jawY}L${hingeX - 104} ${cut - 62}Q${hingeX - 84} ${cut - 24} ${hingeX - 112} ${cut + 8}L${hingeX} ${cut + 10}Z`;
const horn = "M0 0C6-46 34-78 82-84C96-85 98-74 88-68C62-54 50-34 48 4Z";
const spike = "M-27 7L9-31Q21-42 23-26L29 7Z";

const outside = bend + width / 2 - 3;
const spikes = [
  ...[28, 62].map((angle) => {
    const radians = (angle * Math.PI) / 180;
    const x = bendX + outside * Math.sin(radians);
    const y = bendY - outside * Math.cos(radians);
    return `translate(${x.toFixed(1)} ${y.toFixed(1)}) rotate(${angle})`;
  }),
  ...[8, 82, 156].map(
    (y, i) =>
      `translate(${neckX + width / 2 - 3} ${bendY + y}) rotate(90) scale(${1 - i * 0.08})`,
  ),
];

/** The drawing. Its look follows `data-tunnel` on a parent, see wyrm.css. */
export function Wyrm({
  id,
  children,
  hole = true,
}: {
  /** Keeps the clip paths of several drawings on a page apart. */
  id: string;
  /** Drawn in the mouth: in front of the throat, behind the jaws. */
  children?: React.ReactNode;
  /** Without it, the neck runs on past the ground. */
  hole?: boolean;
}) {
  return (
    <>
      <clipPath id={`${id}-eye`}>
        <circle cx={hingeX - 12} cy={top + 14} r="42" />
      </clipPath>
      <clipPath id={`${id}-hole`}>
        <path
          d={`M0-200H1360V${groundY}H${neckX + 122}A122 32 0 0 1 ${neckX - 122} ${groundY}H0Z`}
        />
      </clipPath>
      {hole && (
        <ellipse
          className="wyrm-hole"
          cx={neckX}
          cy={groundY}
          rx="122"
          ry="32"
        />
      )}
      <g clipPath={hole ? `url(#${id}-hole)` : undefined}>
        {spikes.map((transform) => (
          <path
            key={transform}
            className="wyrm-dark"
            d={spike}
            transform={transform}
          />
        ))}
        <path
          className="wyrm-horn-far"
          d={horn}
          transform={`translate(912 ${top + 22}) scale(.92)`}
        />
        <g className="wyrm-jaw">
          <path className="wyrm-throat" d={throat} />
        </g>
        {children}
        <g className="wyrm-jaw">
          <path className="wyrm-dark" d={lowerJaw} />
        </g>
        <path className="wyrm-body" d={body} />
        <path className="wyrm-belly" d={belly} />
        <path className="wyrm-red" data-swell="body" />
        <path className="wyrm-dark" data-swell="belly" />
        <path
          className="wyrm-white"
          d={`M${noseX + 58} ${cut - 2}h34l-17 32Z`}
        />
        <path className="wyrm-red" d={upperJaw} />
        <circle className="wyrm-ink" cx={noseX + 38} cy={top + 20} r="8.5" />
        <path
          className="wyrm-horn"
          d={horn}
          transform={`translate(872 ${top + 20})`}
        />
        <circle className="wyrm-red" cx={hingeX - 12} cy={top + 16} r="58" />
        <g clipPath={`url(#${id}-eye)`}>
          <circle
            className="wyrm-white"
            cx={hingeX - 12}
            cy={top + 14}
            r="42"
          />
          <g className="wyrm-pupil">
            <circle
              className="wyrm-ink"
              cx={hingeX - 20}
              cy={top + 18}
              r="20"
            />
            <circle
              className="wyrm-white"
              cx={hingeX - 27}
              cy={top + 10}
              r="6.5"
            />
          </g>
          <rect
            className="wyrm-lid"
            x={hingeX - 62}
            y={top - 114}
            width="100"
            height="100"
          />
        </g>
      </g>
    </>
  );
}

/** The other end of the wyrm, in a hole of its own. */
export function WyrmTail({ id }: { id: string }) {
  return (
    <>
      <clipPath id={`${id}-tail`}>
        <path
          d={`M1130 0H1400V${groundY}H1306A72 20 0 0 1 1162 ${groundY}H1130Z`}
        />
      </clipPath>
      <ellipse className="wyrm-hole" cx="1234" cy={groundY} rx="72" ry="20" />
      <g clipPath={`url(#${id}-tail)`}>
        <g className="wyrm-tail">
          <path
            className="wyrm-red"
            d="M1212 650C1206 590 1212 548 1240 522L1262 540C1250 564 1252 600 1262 650Z"
          />
          <path
            className="wyrm-dark"
            d="M1226 536C1222 498 1244 468 1284 460C1294 494 1286 528 1260 552Z"
          />
        </g>
      </g>
    </>
  );
}

// ---- A swallowed packet ----------------------------------------------------

/** Points down the middle of the tube: x, y and the direction of the back. */
const spine: [number, number, number, number][] = [];
for (let x = hingeX; x < bendX; x += 6) spine.push([x, headY, 0, -1]);
for (let angle = 0; angle <= 90; angle += 3) {
  const [sin, cos] = [
    Math.sin((angle * Math.PI) / 180),
    Math.cos((angle * Math.PI) / 180),
  ];
  spine.push([bendX + bend * sin, bendY - bend * cos, sin, -cos]);
}
for (let y = bendY + 8; y <= 660; y += 8) spine.push([neckX, y, 1, 0]);

const distances = spine.map(() => 0);
for (let i = 1; i < spine.length; i++) {
  distances[i] =
    distances[i - 1]! +
    Math.hypot(
      spine[i]![0] - spine[i - 1]![0],
      spine[i]![1] - spine[i - 1]![1],
    );
}
const spineLength = distances.at(-1)!;

const ease = (value: number) => {
  const t = Math.min(1, Math.max(0, value));
  return t * t * (3 - 2 * t);
};

/** Outlines of the neck while a packet is `progress` (0 to 1) of the way down. */
export function swallow(progress: number) {
  const packet = progress * (spineLength + 240) - 70;
  const back: string[] = [];
  const front: string[] = [];
  const seam: string[] = [];
  spine.forEach(([x, y, nx, ny], i) => {
    const at = distances[i]!;
    const swell = 19 * Math.exp(-(((at - packet) / 46) ** 2));
    // Nothing swells at the jaw, nor on the tight inside of the bend.
    const outer = width / 2 + swell * ease((at - 15) / 90);
    const inner = width / 2 + swell * ease((at - 225) / 80);
    const point = (offset: number) =>
      `${(x + nx * offset).toFixed(1)} ${(y + ny * offset).toFixed(1)}`;
    back.push(point(outer));
    front.unshift(point(-inner));
    seam.push(point(jaw - inner));
  });
  return {
    body: `M${[...back, ...front].join("L")}Z`,
    belly: `M${[...seam, ...front].join("L")}Z`,
  };
}

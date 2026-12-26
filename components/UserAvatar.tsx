"use client";

import { useId } from "react";

// Blobatar-style avatar: a deterministic organic blob generated from a string
// (email / username), so each user always gets the same unique shape + color,
// with their initial on top. Dependency-free — no npm package, no network.
// Inspired by github.com/Alain00/blobatar (deterministic geometric avatars).

function hashStr(s: string): number {
  let h = 5381;
  for (let i = 0; i < s.length; i++) h = (Math.imul(h, 33) + s.charCodeAt(i)) >>> 0;
  return h >>> 0;
}

// Closed Catmull-Rom → bezier loop through the given points (an organic blob).
function smoothClosed(pts: [number, number][]): string {
  const n = pts.length;
  if (n < 3) return "";
  let d = `M${pts[0][0].toFixed(2)},${pts[0][1].toFixed(2)}`;
  for (let i = 0; i < n; i++) {
    const p0 = pts[(i - 1 + n) % n];
    const p1 = pts[i];
    const p2 = pts[(i + 1) % n];
    const p3 = pts[(i + 2) % n];
    const c1x = p1[0] + (p2[0] - p0[0]) / 6;
    const c1y = p1[1] + (p2[1] - p0[1]) / 6;
    const c2x = p2[0] - (p3[0] - p1[0]) / 6;
    const c2y = p2[1] - (p3[1] - p1[1]) / 6;
    d += ` C${c1x.toFixed(2)},${c1y.toFixed(2)} ${c2x.toFixed(2)},${c2y.toFixed(2)} ${p2[0].toFixed(2)},${p2[1].toFixed(2)}`;
  }
  return d + " Z";
}

function blobPath(seed: number, size: number, points: number): string {
  const cx = size / 2;
  const cy = size / 2;
  const base = size * 0.4;
  let s = (seed ^ 0x9e3779b9) >>> 0;
  const rand = () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 4294967296;
  };
  const pts: [number, number][] = [];
  for (let i = 0; i < points; i++) {
    const ang = (i / points) * Math.PI * 2;
    const r = base * (0.78 + rand() * 0.44);
    pts.push([cx + Math.cos(ang) * r, cy + Math.sin(ang) * r]);
  }
  return smoothClosed(pts);
}

export function UserAvatar({
  name,
  size = 24,
  title,
  className = "",
  animated = false,
}: {
  name: string;
  size?: number;
  title?: string;
  className?: string;
  animated?: boolean;
}) {
  const id = useId();
  const seed = hashStr(name || "?");
  const hue = seed % 360;
  const hue2 = (hue + 40) % 360;
  const points = 6 + (seed % 3); // 6–8 lobes
  // At text size a blob reads as a cut-off icon, so small avatars are plain circles.
  const small = size < 22;
  const r = size / 2;
  const p0 = small ? `M0,${r} a${r},${r} 0 1 0 ${size},0 a${r},${r} 0 1 0 ${-size},0 Z` : blobPath(seed, size, points);
  // Two more blobs with the SAME structure (same point count) so the shape can
  // morph smoothly between them when animated.
  const p1 = blobPath((seed ^ 0x5bd1e995) >>> 0, size, points);
  const p2 = blobPath((seed ^ 0x27d4eb2f) >>> 0, size, points);
  const initial = (name || "?").trim().charAt(0).toUpperCase() || "?";

  return (
    <span className={`inline-flex shrink-0 ${animated ? "ua-animated" : ""} ${className}`} title={title ?? name} style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} aria-hidden>
        <defs>
          <radialGradient id={`b-${id}`} cx="35%" cy="30%" r="80%">
            {/* oklch keeps the white initial readable (4.5:1) on every hue, yellow too. */}
            <stop offset="0%" stopColor={`oklch(0.52 0.17 ${hue2})`} />
            <stop offset="100%" stopColor={`oklch(0.42 0.14 ${hue})`} />
          </radialGradient>
        </defs>
        <path d={p0} fill={`url(#b-${id})`}>
          {animated && (
            <animate
              attributeName="d"
              dur="7s"
              repeatCount="indefinite"
              calcMode="spline"
              keyTimes="0;0.33;0.66;1"
              keySplines="0.45 0 0.55 1;0.45 0 0.55 1;0.45 0 0.55 1"
              values={`${p0};${p1};${p2};${p0}`}
            />
          )}
        </path>
        <text
          x="50%"
          y="52%"
          dominantBaseline="central"
          textAnchor="middle"
          fontSize={size * (small ? 0.55 : 0.42)}
          fontWeight={700}
          fill="rgba(255,255,255,0.95)"
          fontFamily="var(--font-sans), system-ui, sans-serif"
        >
          {initial}
        </text>
      </svg>
    </span>
  );
}

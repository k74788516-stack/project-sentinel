"use client";
import { useEffect, useRef } from "react";
export function Terrain() {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const c = ref.current;
    if (!c) return;
    const g = c.getContext("2d");
    if (!g) return;
    const draw = () => {
      const w = c.clientWidth,
        h = c.clientHeight,
        d = Math.min(devicePixelRatio, 2);
      c.width = w * d;
      c.height = h * d;
      g.scale(d, d);
      for (let z = 0; z < 42; z++) {
        for (let x = -12; x < 120; x++) {
          const a = x / 95,
            b = z / 42;
          const y =
            h * (0.72 + b * 0.32) -
            h *
              (0.53 *
                Math.exp(-((a - 0.56 - b * 0.19) ** 2) / 0.035) *
                Math.exp(-((b - 0.38) ** 2) / 0.18) +
                0.22 * Math.cos(a * 10 + b * 4) +
                0.13 * Math.sin(a * 17 - b * 3));
          const opacity =
            Math.min(1, Math.max(0, a * 2)) * (0.14 + 0.65 * Math.sin(b * 2.7));
          g.fillStyle = `rgba(166,126,255,${opacity})`;
          g.beginPath();
          g.arc(a * w + (z - 15) * 2, y, 0.65 + b * 0.38, 0, Math.PI * 2);
          g.fill();
        }
      }
    };
    draw();
    const o = new ResizeObserver(draw);
    o.observe(c);
    return () => o.disconnect();
  }, []);
  return <canvas ref={ref} className="terrain" aria-hidden="true" />;
}

import { useMemo } from "react";

import { generateQrMatrix } from "../lib/qr";

interface QrCodeSvgProps {
  value: string;
  size?: number;
  label?: string;
}

/**
 * Renders a crisp local SVG QR code with a standard 2-module quiet zone.
 * Never contacts any network endpoint.
 */
export function QrCodeSvg({ value, size = 160, label = "Code QR 2FA" }: QrCodeSvgProps) {
  const pathData = useMemo(() => {
    const matrix = generateQrMatrix(value);
    const parts: string[] = [];
    for (let r = 0; r < matrix.length; r += 1) {
      const row = matrix[r];
      if (!row) {
        continue;
      }
      for (let c = 0; c < row.length; c += 1) {
        if (row[c]) {
          parts.push(`M${c + 2},${r + 2}h1v1h-1z`);
        }
      }
    }
    return { size: matrix.length + 4, d: parts.join("") };
  }, [value]);

  return (
    <svg
      className="qr-svg"
      role="img"
      aria-label={label}
      width={size}
      height={size}
      viewBox={`0 0 ${pathData.size} ${pathData.size}`}
      shapeRendering="crispEdges"
    >
      <rect width={pathData.size} height={pathData.size} fill="#ffffff" rx={1} />
      <path d={pathData.d} fill="#07121f" />
    </svg>
  );
}

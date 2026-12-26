"""Build the dashboard's map, drawn with characters, from Natural Earth data (public domain).

npm pack world-atlas@2 && tar xzf world-atlas-*.tgz
python tools/build_world_map.py package/land-110m.json ssh_ai_honeypot/dashboard/world.txt
"""

import json
import sys
from itertools import pairwise

WIDTH, HEIGHT, TOP, BOTTOM = 1000, 420, 80.0, -58.0
COLUMNS, ROWS, CELL = 104, 26, 413 / 26  # as many characters, and the height of one
SAMPLES = 5  # by side, in each cell: land when more than a third of them are on it


def draw(rings: list[list[tuple[float, float]]]) -> list[str]:
    """One character per cell, by counting how many borders lie to the left of each sample."""
    lines = []
    for row in range(ROWS):
        hits = [0] * COLUMNS
        for k in range(SAMPLES):
            y = (row + (k + 0.5) / SAMPLES) * CELL
            borders = sorted(a + (y - b) * (c - a) / (d - b) for ring in rings for (a, b), (c, d) in pairwise([*ring, ring[0]]) if (b > y) != (d > y))  # fmt: skip
            for column in range(COLUMNS):
                for j in range(SAMPLES):
                    x = (column + (j + 0.5) / SAMPLES) * WIDTH / COLUMNS
                    hits[column] += sum(b < x for b in borders) % 2
        lines.append("".join("•" if h * 3 > SAMPLES**2 else " " for h in hits).rstrip())
    return lines


def main(source: str, target: str) -> None:
    with open(source, encoding="utf-8") as handle:
        topology = json.load(handle)
    sx, sy = topology["transform"]["scale"]
    tx, ty = topology["transform"]["translate"]
    arcs = []
    for arc in topology["arcs"]:
        x = y = 0
        points = []
        for dx, dy in arc:
            x, y = x + dx, y + dy
            points.append((x * sx + tx, y * sy + ty))
        arcs.append(points)
    rings = []
    for geometry in topology["objects"]["land"]["geometries"]:
        polygons = geometry["arcs"] if geometry["type"] == "MultiPolygon" else [geometry["arcs"]]
        for polygon in polygons:
            for ring in polygon:
                points = []
                for index in ring:
                    piece = arcs[index] if index >= 0 else arcs[~index][::-1]
                    points += piece[1:] if points else piece
                if max(p[1] for p in points) < BOTTOM:
                    continue  # Antarctica
                # Rings that cross the antimeridian are unrolled, then drawn on both edges.
                shift, unrolled = 0, [points[0]]
                for (before, _), (lon, lat) in pairwise(points):
                    shift += 360 if lon - before < -180 else -360 if lon - before > 180 else 0
                    unrolled.append((lon + shift, lat))
                offsets = {0}
                if max(p[0] for p in unrolled) > 180.01:
                    offsets.add(-360)
                if min(p[0] for p in unrolled) < -180.01:
                    offsets.add(360)
                for offset in sorted(offsets):
                    flat = []
                    for lon, lat in unrolled:
                        lat = min(max(lat, BOTTOM), TOP)
                        x = round((lon + offset + 180) / 360 * WIDTH, 1)
                        y = round((TOP - lat) / (TOP - BOTTOM) * HEIGHT, 1)
                        if not flat or (x, y) != flat[-1]:
                            flat.append((x, y))
                    if len(flat) > 4:
                        rings.append(flat)
    with open(target, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(draw(rings)))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

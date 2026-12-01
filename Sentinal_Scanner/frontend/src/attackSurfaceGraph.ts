import type { AttackSurfaceNode, AttackSurfaceSnapshot } from "./api";

type Point3 = [number, number, number];
type Relationship = AttackSurfaceSnapshot["relationships"][number];

export function severityColor(severity: string | undefined): string {
  switch (severity?.toLowerCase()) {
    case "critical": return "#ff5263";
    case "high": return "#ff8a4c";
    case "medium": return "#e9bd3f";
    case "low": return "#51bde8";
    default: return "#2dd4a3";
  }
}

export function layoutObservedAttackSurface(
  nodes: AttackSurfaceNode[],
  relationships: Relationship[],
): { nodePositions: Map<string, Point3>; edgeVertices: Float32Array; boundingRadius: number } {
  const types = [...new Set(nodes.map(node => node.type))].sort();
  const countByType = new Map(types.map(type => [
    type,
    nodes.filter(node => node.type === type).length,
  ]));
  const rowByType = new Map<string, number>();
  const nodePositions = new Map<string, Point3>();

  for (const node of nodes) {
    const column = types.indexOf(node.type);
    const row = rowByType.get(node.type) ?? 0;
    rowByType.set(node.type, row + 1);
    const rows = countByType.get(node.type) ?? 1;
    const side = Math.ceil(Math.sqrt(rows));
    const center = (side - 1) / 2;
    nodePositions.set(node.id, [
      (column - (types.length - 1) / 2) * 4.2,
      (center - Math.floor(row / side)) * 0.9,
      (row % side - center) * 0.9,
    ]);
  }

  let boundingRadius = 0;
  for (const position of nodePositions.values()) {
    boundingRadius = Math.max(boundingRadius, Math.hypot(...position));
  }

  const edgeVertices: number[] = [];
  for (const relationship of relationships) {
    const source = nodePositions.get(relationship.source);
    const target = nodePositions.get(relationship.target);
    if (source && target) edgeVertices.push(...source, ...target);
  }

  return { nodePositions, edgeVertices: new Float32Array(edgeVertices), boundingRadius };
}

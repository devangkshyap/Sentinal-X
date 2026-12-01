import assert from "node:assert/strict";
import test from "node:test";
import { layoutObservedAttackSurface, severityColor } from "./attackSurfaceGraph.ts";
import type { AttackSurfaceNode, AttackSurfaceSnapshot } from "./api.ts";

const nodes: AttackSurfaceNode[] = [
  { id: "host-a", type: "host", label: "host-a", scan_id: "scan-a" },
  { id: "service-a", type: "service", label: "HTTPS", scan_id: "scan-a" },
  { id: "finding-a", type: "finding", label: "Observed finding", scan_id: "scan-a", severity: "high" },
];

const relationships: AttackSurfaceSnapshot["relationships"] = [
  { source: "host-a", target: "service-a", type: "exposes", label: "service" },
  { source: "service-a", target: "finding-a", type: "contains_finding", label: "finding" },
  { source: "missing-node", target: "finding-a", type: "unavailable", label: "missing" },
];

test("3D edges are built only from relationships with observed endpoint nodes", () => {
  const graph = layoutObservedAttackSurface(nodes, relationships);

  assert.equal(graph.nodePositions.size, 3);
  assert.equal(graph.edgeVertices.length, 12);
  const expectedEdge = new Float32Array([
    ...graph.nodePositions.get("host-a")!,
    ...graph.nodePositions.get("service-a")!,
  ]);
  assert.deepEqual(
    Array.from(graph.edgeVertices.slice(0, 6)),
    Array.from(expectedEdge),
  );
});

test("empty and disconnected scanner data produce no invented edges", () => {
  assert.equal(layoutObservedAttackSurface([], relationships).edgeVertices.length, 0);
  assert.equal(
    layoutObservedAttackSurface(nodes, [
      { source: "host-a", target: "missing-node", type: "unknown", label: "unknown" },
    ]).edgeVertices.length,
    0,
  );
});

test("large scan graphs stay inside a camera-fit 3D layout", () => {
  const manyNodes = Array.from({ length: 1024 }, (_, index) => ({
    id: `endpoint-${index}`,
    type: "endpoint",
    label: `Endpoint ${index}`,
    scan_id: "scan-a",
  }));
  const graph = layoutObservedAttackSurface(manyNodes, []);

  assert.equal(graph.nodePositions.size, manyNodes.length);
  assert.ok(graph.boundingRadius < 25);
  assert.ok(
    [...graph.nodePositions.values()].every(point =>
      point.every(coordinate => Math.abs(coordinate) < 15),
    ),
  );
});

test("risk visualization uses scanner severity and has a neutral default", () => {
  assert.equal(severityColor("critical"), "#ff5263");
  assert.equal(severityColor("high"), "#ff8a4c");
  assert.equal(severityColor(undefined), "#2dd4a3");
});

import { Html, OrbitControls } from "@react-three/drei";
import { Canvas } from "@react-three/fiber";
import { useEffect, useMemo, useState } from "react";
import { BufferGeometry, Float32BufferAttribute } from "three";
import type { AttackSurfaceNode, AttackSurfaceSnapshot } from "./api";
import { layoutObservedAttackSurface, severityColor } from "./attackSurfaceGraph";

type Relationship = AttackSurfaceSnapshot["relationships"][number];
type Point3 = [number, number, number];

function AttackSurfaceNodeMesh({
  node,
  position,
  selected,
  onHover,
  onSelect,
}: {
  node: AttackSurfaceNode;
  position: Point3;
  selected: boolean;
  onHover: (node: AttackSurfaceNode | null) => void;
  onSelect: (node: AttackSurfaceNode) => void;
}) {
  const [hovered, setHovered] = useState(false);
  const color = severityColor(node.severity);
  const label = node.label || node.value || node.type;

  return (
    <group position={position}>
      <mesh
        scale={selected ? 1.28 : hovered ? 1.16 : 1}
        onClick={event => {
          event.stopPropagation();
          onSelect(node);
        }}
        onPointerOver={event => {
          event.stopPropagation();
          setHovered(true);
          onHover(node);
        }}
        onPointerOut={() => {
          setHovered(false);
          onHover(null);
        }}
      >
        <sphereGeometry args={[node.type === "finding" ? 0.26 : 0.2, 20, 20]} />
        <meshStandardMaterial
          color={color}
          emissive={color}
          emissiveIntensity={selected || hovered ? 0.45 : 0.16}
          roughness={0.35}
        />
      </mesh>
      {(selected || hovered) && (
        <Html center position={[0, 0.4, 0]} distanceFactor={14} zIndexRange={[20, 0]}>
          <span className={`attack-surface-3d-label ${selected ? "selected" : ""}`}>
            {label}
          </span>
        </Html>
      )}
    </group>
  );
}

export default function AttackSurface3D({
  nodes,
  relationships,
  motionEnabled,
  onFallback,
}: {
  nodes: AttackSurfaceNode[];
  relationships: Relationship[];
  motionEnabled: boolean;
  onFallback: () => void;
}) {
  const [selectedNode, setSelectedNode] = useState<AttackSurfaceNode | null>(null);
  const [hoveredNode, setHoveredNode] = useState<AttackSurfaceNode | null>(null);
  const layout = useMemo(
    () => layoutObservedAttackSurface(nodes, relationships),
    [nodes, relationships],
  );
  const nodePositions = layout.nodePositions;
  const edgeGeometry = useMemo(() => {
    const geometry = new BufferGeometry();
    geometry.setAttribute("position", new Float32BufferAttribute(layout.edgeVertices, 3));
    return geometry;
  }, [layout]);
  useEffect(() => () => edgeGeometry.dispose(), [edgeGeometry]);

  const selected = nodes.find(node => node.id === selectedNode?.id) ?? null;
  const inspected = nodes.find(node => node.id === hoveredNode?.id) ?? selected;
  const cameraFov = 44;
  const cameraDistance = Math.max(
    14,
    layout.boundingRadius / Math.sin((cameraFov * Math.PI) / 360) * 1.15,
  );

  if (nodes.length === 0) {
    return <p className="attack-surface-no-edges">No observed assets are available to visualize.</p>;
  }

  return (
    <section className="attack-surface-3d" aria-label="Three-dimensional observed attack surface">
      <header>
        <strong>Observed 3D relationships</strong>
        <span>{nodes.length} scan-derived nodes · {relationships.length} recorded relationships</span>
      </header>
      <Canvas
        aria-label="Interactive three-dimensional graph of observed scan assets and relationships"
        camera={{
          position: [cameraDistance * 0.48, cameraDistance * 0.38, cameraDistance],
          fov: cameraFov,
        }}
        fallback={
          <div className="attack-surface-3d-fallback" role="status">
            <strong>3D graphics are unavailable in this browser.</strong>
            <button type="button" onClick={onFallback}>Use the 2D relationship graph</button>
          </div>
        }
      >
        <color attach="background" args={["#07111b"]} />
        <ambientLight intensity={1.1} />
        <pointLight position={[6, 8, 12]} intensity={2} color="#d8fff5" />
        <lineSegments geometry={edgeGeometry}>
          <lineBasicMaterial color="#5ab9aa" transparent opacity={0.24} />
        </lineSegments>
        {nodes.map(node => {
          const position = nodePositions.get(node.id);
          return position ? (
            <AttackSurfaceNodeMesh
              key={node.id}
              node={node}
              position={position}
              selected={node.id === selected?.id}
              onHover={setHoveredNode}
              onSelect={setSelectedNode}
            />
          ) : null;
        })}
        <OrbitControls autoRotate={motionEnabled} autoRotateSpeed={0.8} enableDamping={motionEnabled} makeDefault />
      </Canvas>
      <div className="attack-surface-3d-details" aria-live="polite">
        {inspected
          ? <><span>{inspected.type.replace(/_/g, " ")}</span><strong>{inspected.label}</strong><small>{String(inspected.value || inspected.id)}</small>{inspected.severity && <b style={{ color: severityColor(inspected.severity) }}>{inspected.severity}</b>}</>
          : <span>Hover over a node or select it from the asset list to inspect observed details.</span>}
      </div>
      <div className="attack-surface-3d-node-list" role="group" aria-label="Select a discovered asset">
        {nodes.map(node => (
          <button
            key={node.id}
            type="button"
            aria-pressed={node.id === selected?.id}
            onClick={() => setSelectedNode(node)}
          >
            <i style={{ backgroundColor: severityColor(node.severity) }} />
            <span>{node.type.replace(/_/g, " ")}</span>
            <strong>{node.label}</strong>
          </button>
        ))}
      </div>
    </section>
  );
}

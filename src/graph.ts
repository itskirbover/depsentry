import type { DependencyEntry, DependencyGraph, GraphNode, ParsedManifest } from "./types.ts";

export function buildDependencyGraph(manifests: readonly ParsedManifest[]): DependencyGraph {
  const entryMap = new Map<string, DependencyEntry>();
  const adj = new Map<string, Set<string>>();
  const fanInCount = new Map<string, number>();

  for (const manifest of manifests) {
    for (const dep of manifest.dependencies) {
      const existing = entryMap.get(dep.id);
      if (!existing || dep.dependencies.length > existing.dependencies.length || dep.isDirect) {
        entryMap.set(dep.id, {
          ...dep,
          isDirect: Boolean(existing?.isDirect || dep.isDirect),
          dependencies:
            existing && existing.dependencies.length > dep.dependencies.length
              ? existing.dependencies
              : dep.dependencies,
        });
      }
      if (!adj.has(dep.id)) {
        adj.set(dep.id, new Set<string>());
      }
      if (!fanInCount.has(dep.id)) {
        fanInCount.set(dep.id, 0);
      }
    }
  }

  const MAX_REPORTED_CYCLES = 50;
  const selfLoops = new Set<string>();

  let totalEdges = 0;
  for (const [id, entry] of entryMap) {
    const targets = adj.get(id)!;
    for (const childId of entry.dependencies) {
      if (!entryMap.has(childId)) continue;
      if (childId === id) {
        selfLoops.add(id);
        continue;
      }
      if (!targets.has(childId)) {
        targets.add(childId);
        totalEdges++;
        fanInCount.set(childId, (fanInCount.get(childId) ?? 0) + 1);
      }
    }
  }

  const roots: string[] = [];
  for (const [id, entry] of entryMap) {
    if (entry.isDirect || (fanInCount.get(id) ?? 0) === 0) {
      roots.push(id);
    }
  }

  // BFS from all roots to determine minimum depth of each node
  const depthMap = new Map<string, number>();
  const queue: string[] = [];
  for (const root of roots) {
    depthMap.set(root, 0);
    queue.push(root);
  }

  let head = 0;
  while (head < queue.length) {
    const current = queue[head++]!;
    const currentDepth = depthMap.get(current) ?? 0;
    const neighbors = adj.get(current);
    if (!neighbors) continue;
    for (const next of neighbors) {
      if (!depthMap.has(next)) {
        depthMap.set(next, currentDepth + 1);
        queue.push(next);
      }
    }
  }

  // 3-color DFS cycle detection (0 = unvisited, 1 = visiting, 2 = visited)
  const color = new Map<string, number>();
  const stack: string[] = [];
  const cycles: string[][] = [];
  const seenCycleKeys = new Set<string>();

  for (const loopId of selfLoops) {
    if (cycles.length >= MAX_REPORTED_CYCLES) break;
    seenCycleKeys.add(loopId);
    cycles.push([loopId, loopId]);
  }

  function dfs(nodeId: string): void {
    color.set(nodeId, 1);
    stack.push(nodeId);
    const neighbors = adj.get(nodeId);
    if (neighbors) {
      for (const next of neighbors) {
        const state = color.get(next) ?? 0;
        if (state === 1) {
          if (cycles.length < MAX_REPORTED_CYCLES) {
            const idx = stack.indexOf(next);
            if (idx !== -1) {
              const cycle = [...stack.slice(idx), next];
              const canonical = [...cycle.slice(0, -1)].sort().join("->");
              if (!seenCycleKeys.has(canonical)) {
                seenCycleKeys.add(canonical);
                cycles.push(cycle);
              }
            }
          }
        } else if (state === 0) {
          dfs(next);
        }
      }
    }
    stack.pop();
    color.set(nodeId, 2);
  }

  for (const id of entryMap.keys()) {
    if ((color.get(id) ?? 0) === 0) {
      dfs(id);
    }
  }

  const nodes = new Map<string, GraphNode>();
  let maxDepth = 0;
  for (const [id, entry] of entryMap) {
    const depth = depthMap.get(id) ?? 0;
    if (depth > maxDepth) maxDepth = depth;
    const deps = [...(adj.get(id) ?? [])];
    nodes.set(id, {
      id,
      name: entry.name,
      versionSpec: entry.versionSpec,
      ecosystem: entry.ecosystem,
      isDirect: entry.isDirect,
      depth,
      fanIn: fanInCount.get(id) ?? 0,
      fanOut: deps.length,
      dependencies: deps,
    });
  }

  return {
    nodes,
    roots,
    cycles,
    maxDepth,
    totalEdges,
  };
}

/**
 * Finds the shortest dependency path from any direct root to the target package ID
 * using Breadth-First Search (BFS). Returns readable "name@version" labels.
 */
export function findShortestDependencyPath(
  graph: DependencyGraph,
  targetId: string
): readonly string[] | undefined {
  if (!graph.nodes.has(targetId)) return undefined;

  const parent = new Map<string, string | null>();
  const queue: string[] = [];

  for (const root of graph.roots) {
    if (root === targetId) {
      const node = graph.nodes.get(root)!;
      return [`${node.name}@${node.versionSpec}`];
    }
    parent.set(root, null);
    queue.push(root);
  }

  let head = 0;
  while (head < queue.length) {
    const current = queue[head++]!;
    const node = graph.nodes.get(current);
    if (!node) continue;

    for (const next of node.dependencies) {
      if (parent.has(next)) continue;
      parent.set(next, current);
      if (next === targetId) {
        const pathIds: string[] = [];
        let cursor: string | null | undefined = targetId;
        while (cursor) {
          pathIds.push(cursor);
          cursor = parent.get(cursor);
        }
        pathIds.reverse();
        return pathIds.map((id) => {
          const n = graph.nodes.get(id);
          return n ? `${n.name}@${n.versionSpec}` : id;
        });
      }
      queue.push(next);
    }
  }

  const fallback = graph.nodes.get(targetId)!;
  return [`${fallback.name}@${fallback.versionSpec}`];
}

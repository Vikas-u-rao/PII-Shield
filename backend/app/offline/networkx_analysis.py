"""
NetworkX Offline Linkage Risk Analysis
Builds co-occurrence graphs for closed sessions to compute post-session linkage risk reports.
Follows PIIShield_Spec_v2.md §21.
DISCLAIMER: Offline diagnostic only; does NOT prevent live re-identification (§21).
"""

from typing import Dict, Any, List, Tuple
import networkx as nx


class SessionLinkageAnalyzer:
    """Constructs entity co-occurrence graphs to assess cross-request linkage risk."""

    def __init__(self, session_id: str):
        self.session_id = session_id
        self.graph = nx.Graph()

    def build_graph_from_session(self, session_entities_per_request: List[List[str]]) -> nx.Graph:
        """
        Adds nodes (pseudonyms/entity types) and weighted edges (co-occurrences).
        `session_entities_per_request`: List of entity lists per request in this session.
        """
        self.graph.clear()

        for entity_list in session_entities_per_request:
            unique_entities = sorted(list(set(entity_list)))

            # Add nodes
            for entity in unique_entities:
                if not self.graph.has_node(entity):
                    self.graph.add_node(entity, appearance_count=1)
                else:
                    self.graph.nodes[entity]["appearance_count"] += 1

            # Add / update co-occurrence edges
            for i in range(len(unique_entities)):
                for j in range(i + 1, len(unique_entities)):
                    u = unique_entities[i]
                    v = unique_entities[j]
                    if self.graph.has_edge(u, v):
                        self.graph[u][v]["weight"] += 1
                    else:
                        self.graph.add_edge(u, v, weight=1)

        return self.graph

    def generate_risk_report(self) -> Dict[str, Any]:
        """
        Calculates degree centrality, betweenness centrality, and overall linkage risk score.
        Follows PIIShield_Spec_v2.md §21.
        """
        if self.graph.number_of_nodes() == 0:
            return {
                "session_id": self.session_id,
                "node_count": 0,
                "edge_count": 0,
                "linkage_risk_score": 0.0,
                "centrality": {},
                "high_risk_pairs": [],
            }

        # Centrality metrics
        deg_centrality = nx.degree_centrality(self.graph)
        try:
            betweenness = nx.betweenness_centrality(self.graph)
        except Exception:
            betweenness = {}

        # High co-occurrence pairs (edges with weight > 1)
        high_risk_pairs: List[Dict[str, Any]] = []
        for u, v, data in self.graph.edges(data=True):
            weight = data.get("weight", 1)
            if weight >= 1:
                high_risk_pairs.append({
                    "entity_a": u,
                    "entity_b": v,
                    "co_occurrence_count": weight,
                })
        high_risk_pairs.sort(key=lambda x: x["co_occurrence_count"], reverse=True)

        # Normalized linkage risk score (density * average degree)
        density = nx.density(self.graph)
        num_nodes = self.graph.number_of_nodes()
        avg_degree = sum(dict(self.graph.degree()).values()) / max(num_nodes, 1)

        # Scale risk between 0.0 and 1.0
        raw_score = density * 0.5 + min(avg_degree / 5.0, 1.0) * 0.5
        linkage_risk_score = round(min(raw_score, 1.0), 3)

        return {
            "session_id": self.session_id,
            "node_count": num_nodes,
            "edge_count": self.graph.number_of_edges(),
            "density": round(density, 3),
            "linkage_risk_score": linkage_risk_score,
            "degree_centrality": {k: round(v, 3) for k, v in deg_centrality.items()},
            "betweenness_centrality": {k: round(v, 3) for k, v in betweenness.items()},
            "high_risk_pairs": high_risk_pairs,
        }

"""
Unit Tests for NetworkX Linkage Risk Analysis (PIIShield_Spec_v2.md §21)
"""

from app.offline.networkx_analysis import SessionLinkageAnalyzer


def test_session_linkage_analysis():
    analyzer = SessionLinkageAnalyzer(session_id="test_session_graph")

    # Simulate 3 requests in a session
    requests_data = [
        ["⟦PII_PERSON_01⟧", "⟦PII_PHONE_NUMBER_01⟧", "LOCATION"],
        ["⟦PII_PERSON_01⟧", "ORGANIZATION"],
        ["⟦PII_PERSON_01⟧", "⟦PII_PHONE_NUMBER_01⟧", "EMAIL_ADDRESS"],
    ]

    graph = analyzer.build_graph_from_session(requests_data)
    assert graph.number_of_nodes() == 5
    assert graph.has_edge("⟦PII_PERSON_01⟧", "⟦PII_PHONE_NUMBER_01⟧")
    # Co-occurred twice
    assert graph["⟦PII_PERSON_01⟧"]["⟦PII_PHONE_NUMBER_01⟧"]["weight"] == 2

    report = analyzer.generate_risk_report()
    assert report["session_id"] == "test_session_graph"
    assert report["node_count"] == 5
    assert report["linkage_risk_score"] > 0.0
    assert "⟦PII_PERSON_01⟧" in report["degree_centrality"]

    # Highest risk pair should be PERSON_01 and PHONE_NUMBER_01
    top_pair = report["high_risk_pairs"][0]
    assert top_pair["co_occurrence_count"] == 2

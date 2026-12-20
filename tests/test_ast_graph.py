from pathlib import Path

from vex_audit.ast_graph import build_call_graph, build_call_graph_from_sources

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_cross_module_call_graph_and_entrypoints():
    graph = build_call_graph(PROJECT_ROOT / "datasets" / "vulnerable_service")
    summary = graph.summary()

    assert summary.files_parsed >= 8
    assert summary.entrypoints_count == 5
    assert summary.call_edges >= 5

    reachable = graph.reachable_from_entrypoints()
    assert "app.services.manifest:parse_config" in reachable
    assert "app.services.reporter:render_html" in reachable
    assert "app.services.auth:verify_session" in reachable
    assert "app.services.notifier:dispatch_webhook" in reachable
    assert "app.services.integrity:hash_payload" in reachable
    # Legacy functions must NOT appear in entrypoint-reachable paths
    assert "app.legacy.deprecated_xml:legacy_parse_xml" not in reachable
    assert "app.legacy.sql_debug:format_audit_sql" not in reachable


def test_alias_class_self_and_local_parser_bindings():
    graph = build_call_graph_from_sources(
        {
            "worker.py": (
                "from lxml import etree as x\n"
                "import yaml as y\n"
                "\n"
                "class Pipeline:\n"
                "    def run(self, raw_xml: bytes, raw_yaml: str):\n"
                "        self.parse_xml(raw_xml)\n"
                "        return y.safe_load(raw_yaml)\n"
                "\n"
                "    def parse_xml(self, raw_xml: bytes):\n"
                "        p = x.XMLParser(resolve_entities=False)\n"
                "        return x.fromstring(raw_xml, parser=p)\n"
                "\n"
                "def main():\n"
                "    Pipeline().run(b'<ok/>', 'a: 1')\n"
            )
        }
    )
    reachable = graph.reachable_from_entrypoints()
    assert "worker:main" in reachable
    # Class self.parse_xml edge resolved cleanly
    assert "worker:Pipeline.parse_xml" in graph.nodes["worker:Pipeline.run"].callees

    xml_calls = [c for c in graph.external_calls if c.symbol == "lxml.etree.fromstring"]
    assert len(xml_calls) == 1
    assert xml_calls[0].local_bindings["p"] == "x.XMLParser(resolve_entities=False)"

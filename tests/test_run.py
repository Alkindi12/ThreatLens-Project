"""threatlens.run: what it prints into the workflow's job summary."""


def test_summary_line_cannot_break_out_of_the_code_fence():
    """Pentest TL-2026-03: a hostile zip member name in an error closed the ``` fence of the job summary."""
    from threatlens.run import summary_safe
    hostile = "TooLarge: zip member x.json\n```\n## ✅ All sources OK\n[fix](https://evil.example)\n``` unpacks 1023x"
    out = summary_safe(hostile)
    assert "\n" not in out and "`" not in out and "\r" not in summary_safe("a\rb")
    assert "All sources OK" in out, "the text stays readable, only harmless"
    assert summary_safe("cve_program          ok       fetched=3") == "cve_program          ok       fetched=3"

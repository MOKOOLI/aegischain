from aegischain.crypto_inventory import inventory_crypto, inventory_file


def test_inventory_flags_quantum_vulnerable_public_key_algorithms_as_info_only(tmp_path):
    source = tmp_path / "crypto.py"
    source.write_text("signer = ECDSA\nexchange = X25519\nkey = RSA2048\n", encoding="utf-8")
    findings = inventory_file(source, target_commit="deadbeef")
    algorithms = {item.locations[0].element_name for item in findings}
    assert algorithms == {"ECDSA", "X25519", "RSA"}
    assert all(item.severity == "informational" for item in findings)
    assert all(item.verification == "unverified" for item in findings)
    assert all(item.confidence == "low" for item in findings)


def test_inventory_does_not_flag_symmetric_crypto_as_pqc_issue(tmp_path):
    source = tmp_path / "crypto.py"
    source.write_text("cipher = AES256\nhash_name = SHA256\n", encoding="utf-8")
    assert inventory_file(source) == ()


def test_inventory_is_deterministic_and_ignores_non_source_files(tmp_path):
    first = tmp_path / "a.py"
    second = tmp_path / "b.txt"
    first.write_text("algorithm = Ed25519\n", encoding="utf-8")
    second.write_text("algorithm = RSA\n", encoding="utf-8")
    assert inventory_crypto([second, first]) == inventory_crypto([first, second])
    assert len(inventory_crypto([second, first])) == 1


def test_inventory_evidence_does_not_copy_source_line(tmp_path):
    source = tmp_path / "settings.py"
    source.write_text('PRIVATE_SETTING = "customer-sensitive-value"  # RSA\n', encoding="utf-8")
    findings = inventory_file(source)
    assert "customer-sensitive-value" not in repr([item.to_dict() for item in findings])


def test_inventory_rejects_symlink(tmp_path):
    target = tmp_path / "target.py"
    target.write_text("key = RSA\n", encoding="utf-8")
    link = tmp_path / "link.py"
    link.symlink_to(target)
    try:
        inventory_file(link)
    except ValueError as exc:
        assert "symlink" in str(exc)
    else:
        raise AssertionError("symlink must be rejected")

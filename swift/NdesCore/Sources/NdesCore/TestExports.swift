#if NDES_TESTVECTORS
// Compiled only with `--traits NDES_TESTVECTORS`, for interop checks against
// the Go CLI. A normal build has none of this; scripts/check-release-symbols.sh
// verifies that.

public enum TestExports {
    /// `inbox_pub: <b64>`, `recovery_key: <grouped>` and `vk: <hex>`.
    public static func keyReport(_ vault: Vault) -> String {
        "inbox_pub: \(Base64.encode(vault.inboxPublicKey))\n"
            + "recovery_key: \(vault.recoveryKey)\n"
            + "vk: \(hexEncode(keyBytes(vault.vk)))\n"
    }
}
#endif

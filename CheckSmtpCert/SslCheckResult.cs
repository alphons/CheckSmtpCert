namespace CheckSmtpCert;

/// <summary>
/// Structured outcome of an SSL/TLS STARTTLS check, so callers can consume the
/// result programmatically (protocol, cipher, chain, validity) instead of
/// depending on parsed console output.
/// </summary>
public sealed record SslCheckResult
{
	public required string MailHost { get; init; }

	public required int MailPort { get; init; }

	public required bool IsValid { get; init; }

	public required string Protocol { get; init; }

	public required string Cipher { get; init; }

	public required DateTime NotAfter { get; init; }

	public required IReadOnlyList<SslChainEntry> ChainEntries { get; init; }

	public required string VerificationMessage { get; init; }

}

/// <summary>
/// One certificate found in the validated chain (e.g. leaf, intermediate CA, or root).
/// </summary>
public sealed record SslChainEntry(int Index, string Label, string Subject);

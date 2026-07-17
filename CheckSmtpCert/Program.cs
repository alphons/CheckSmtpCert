using CheckSmtpCert;

// Example entry point for SslChecker: dotnet run <mailHost> <mailPort>
if (args.Length < 2)
{
	Console.WriteLine("Usage: MailDiagnostics <mailHost> <mailPort>");
	return 1;
}

string mailHost = args[0];
int mailPort = int.Parse(args[1]);

try
{
	// SslChecker returns a result object
	SslCheckResult result = await SslChecker.InvokeSslCheckAsync(mailHost, mailPort);

	// Show the certificate chain straight from the result object, independent of the log lines.
	Console.WriteLine();
	Console.WriteLine($"Certificaat voor {result.MailHost}:{result.MailPort}");

	Console.WriteLine($"  Geldig tot (leaf) : {result.NotAfter:yyyy-MM-dd HH:mm:ss} UTC");
	Console.WriteLine($"  Protocol          : {result.Protocol}");
	Console.WriteLine($"  Cipher            : {result.Cipher}");
	Console.WriteLine($"  Verificatie       : {result.VerificationMessage}");
	Console.WriteLine();
	foreach (SslChainEntry entry in result.ChainEntries)
	{
		Console.WriteLine($"  [{entry.Index}] {entry.Label,-8}: {entry.Subject}");
	}

	return result.IsValid ? 0 : 1;

}
catch (Exception exception)
{
	Console.WriteLine($"FOUT: {exception.Message}");
	return 1;
}


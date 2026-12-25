using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace SentinelOS.Server.Services;

/// <summary>
/// Pure .NET 10 RFC 6238 TOTP &amp; RFC 4648 Base32 implementation with replay protection.
/// </summary>
public static class TotpService
{
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private const int StepSeconds = 30;
    private const int Digits = 6;

    public static string GenerateSecretBase32(int byteLength = 20)
    {
        return ToBase32(RandomNumberGenerator.GetBytes(byteLength));
    }

    public static string BuildOtpAuthUri(string username, string secretBase32, string issuer = "SentinelOS Lite")
    {
        string encIssuer = Uri.EscapeDataString(issuer);
        string encLabel = Uri.EscapeDataString($"{issuer}:{username}");
        return $"otpauth://totp/{encLabel}?secret={secretBase32}&issuer={encIssuer}&algorithm=SHA1&digits={Digits}&period={StepSeconds}";
    }

    public static long GetCurrentTimeStep(DateTimeOffset? now = null)
    {
        long unixSeconds = (now ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        return unixSeconds / StepSeconds;
    }

    public static string ComputeTotp(byte[] key, long timeStep)
    {
        var counter = new byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counter, timeStep);

        using var hmac = new HMACSHA1(key);
        var hash = hmac.ComputeHash(counter);
        int offset = hash[^1] & 0x0F;
        int binary = ((hash[offset] & 0x7F) << 24)
                   | ((hash[offset + 1] & 0xFF) << 16)
                   | ((hash[offset + 2] & 0xFF) << 8)
                   | (hash[offset + 3] & 0xFF);
        int otp = binary % 1_000_000;
        return otp.ToString("D6");
    }

    public static bool VerifyCode(string secretBase32, string? rawCode, long lastUsedStep, out long matchedStep)
    {
        matchedStep = -1;
        if (string.IsNullOrWhiteSpace(secretBase32) || string.IsNullOrWhiteSpace(rawCode))
        {
            return false;
        }

        string code = new string(rawCode.Where(char.IsDigit).ToArray());
        if (code.Length != Digits)
        {
            return false;
        }

        byte[] key;
        try
        {
            key = FromBase32(secretBase32);
        }
        catch
        {
            return false;
        }

        long currentStep = GetCurrentTimeStep();
        byte[] providedBytes = Encoding.ASCII.GetBytes(code);

        for (long delta = -1; delta <= 1; delta++)
        {
            long step = currentStep + delta;
            if (step <= lastUsedStep)
            {
                continue; // Strict replay protection (OWASP ASVS 2.8)
            }

            string expected = ComputeTotp(key, step);
            byte[] expectedBytes = Encoding.ASCII.GetBytes(expected);
            if (CryptographicOperations.FixedTimeEquals(providedBytes, expectedBytes))
            {
                matchedStep = step;
                return true;
            }
        }
        return false;
    }

    public static List<string> GenerateRecoveryCodes(int count = 8)
    {
        const string chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        var codes = new List<string>(count);
        for (int i = 0; i < count; i++)
        {
            var buf = new char[9];
            for (int j = 0; j < 9; j++)
            {
                buf[j] = (j == 4) ? '-' : chars[RandomNumberGenerator.GetInt32(chars.Length)];
            }
            codes.Add(new string(buf));
        }
        return codes;
    }

    public static string ToBase32(byte[] data)
    {
        if (data.Length == 0) return string.Empty;
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = data[0];
        int next = 1;
        int bitsLeft = 8;

        while (bitsLeft > 0 || next < data.Length)
        {
            if (bitsLeft < 5)
            {
                if (next < data.Length)
                {
                    buffer <<= 8;
                    buffer |= data[next++] & 0xFF;
                    bitsLeft += 8;
                }
                else
                {
                    int pad = 5 - bitsLeft;
                    buffer <<= pad;
                    bitsLeft += pad;
                }
            }
            int index = (buffer >> (bitsLeft - 5)) & 0x1F;
            bitsLeft -= 5;
            sb.Append(Base32Alphabet[index]);
        }
        return sb.ToString();
    }

    public static byte[] FromBase32(string base32)
    {
        string clean = base32.Trim().TrimEnd('=').Replace(" ", "").ToUpperInvariant();
        if (clean.Length == 0) return Array.Empty<byte>();

        var output = new List<byte>(clean.Length * 5 / 8);
        int buffer = 0;
        int bitsLeft = 0;

        foreach (char c in clean)
        {
            int val = Base32Alphabet.IndexOf(c);
            if (val < 0) throw new FormatException($"Invalid Base32 char: {c}");
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                output.Add((byte)((buffer >> (bitsLeft - 8)) & 0xFF));
                bitsLeft -= 8;
            }
        }
        return output.ToArray();
    }
}

using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace FileGuard
{
    /// <summary>
    /// PBKDF2-HMAC-SHA512 from Windows' own crypto library, available since Windows 7.
    /// (.NET 3.5 only has the SHA-1 version.)
    /// </summary>
    internal static class Password
    {
        public const int MinLength = 8;
        private const int MinIterations = 210000;
        private const int MaxIterations = 5000000;
        private const int TargetMilliseconds = 500;

        public static string Hash(string password)
        {
            if (password == null || password.Length < MinLength)
                throw new GuardException("Choose a password with at least " + MinLength + " characters.");

            byte[] salt = new byte[16];
            new RNGCryptoServiceProvider().GetBytes(salt);

            // Make guessing as slow as this computer allows without annoying its users.
            const int sample = 50000;
            Stopwatch watch = Stopwatch.StartNew();
            Derive(password, salt, sample);
            double perMillisecond = sample / Math.Max(1.0, watch.Elapsed.TotalMilliseconds);
            int iterations = (int)Math.Min(MaxIterations, Math.Max(MinIterations, perMillisecond * TargetMilliseconds));

            return iterations + ":" + Convert.ToBase64String(salt) + ":" + Convert.ToBase64String(Derive(password, salt, iterations));
        }

        public static bool Verify(string password, string stored)
        {
            string[] parts = stored.Split(':');
            byte[] expected = Convert.FromBase64String(parts[2]);
            byte[] actual = Derive(password ?? "", Convert.FromBase64String(parts[1]), int.Parse(parts[0]));
            int difference = expected.Length ^ actual.Length;
            for (int i = 0; i < expected.Length && i < actual.Length; i++) difference |= expected[i] ^ actual[i];
            return difference == 0;
        }

        private static byte[] Derive(string password, byte[] salt, int iterations)
        {
            IntPtr algorithm;
            Check(BCryptOpenAlgorithmProvider(out algorithm, "SHA512", null, 8 /* HMAC */));
            try
            {
                byte[] secret = Encoding.UTF8.GetBytes(password);
                byte[] key = new byte[64];
                Check(BCryptDeriveKeyPBKDF2(algorithm, secret, secret.Length, salt, salt.Length, (ulong)iterations, key, key.Length, 0));
                return key;
            }
            finally
            {
                BCryptCloseAlgorithmProvider(algorithm, 0);
            }
        }

        private static void Check(int status)
        {
            if (status != 0) throw new Win32Exception("Windows crypto error 0x" + status.ToString("X8"));
        }

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        private static extern int BCryptOpenAlgorithmProvider(out IntPtr algorithm, string id, string provider, uint flags);

        [DllImport("bcrypt.dll")]
        private static extern int BCryptCloseAlgorithmProvider(IntPtr algorithm, uint flags);

        [DllImport("bcrypt.dll")]
        private static extern int BCryptDeriveKeyPBKDF2(IntPtr algorithm, byte[] password, int passwordLength, byte[] salt, int saltLength, ulong iterations, byte[] key, int keyLength, uint flags);
    }

    /// <summary>Checks passwords one at a time and makes repeated wrong guesses wait longer and longer.</summary>
    internal sealed class PasswordGate
    {
        private const int FreeTries = 3;
        private const int MaxWaitSeconds = 300;

        private readonly Stopwatch clock = Stopwatch.StartNew();
        private int failures;
        private TimeSpan openAt;

        public void Check(string password, string stored)
        {
            lock (clock)
            {
                TimeSpan wait = openAt - clock.Elapsed;
                if (wait > TimeSpan.Zero)
                    throw new GuardException("Too many wrong passwords. Try again in " + (int)Math.Ceiling(wait.TotalSeconds) + " seconds.");
                if (Password.Verify(password, stored))
                {
                    failures = 0;
                    return;
                }
                failures++;
                if (failures >= FreeTries)
                    openAt = clock.Elapsed + TimeSpan.FromSeconds(Math.Min(MaxWaitSeconds, 5 * Math.Pow(2, failures - FreeTries)));
                throw new WrongPasswordException();
            }
        }
    }

    internal sealed class WrongPasswordException : GuardException
    {
        public WrongPasswordException() : base("The password is not correct.") { }
    }
}

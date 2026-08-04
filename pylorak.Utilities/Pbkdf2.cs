using System;
using System.Security.Cryptography;
using System.Text;

namespace pylorak.Utilities
{
    public static class Pbkdf2
    {
        private const string CurrentAlgorithm = "Pbkdf2Sha256";
        public const int CurrentIterations = 600000;
        public const int CurrentHashBytes = 32;
        public const int CurrentSaltBytes = 16;

        private static byte[] DeriveSha256(string text, byte[] salt, int iterations, int numBytes)
        {
            using var hasher = new Rfc2898DeriveBytes(text, salt, iterations, HashAlgorithmName.SHA256);
            return hasher.GetBytes(numBytes);
        }

        public static string GetHashForStorage(string text)
        {
            byte[] salt = new byte[CurrentSaltBytes];
            using (var random = RandomNumberGenerator.Create())
                random.GetBytes(salt);
            byte[] hash = DeriveSha256(text, salt, CurrentIterations, CurrentHashBytes);
            return string.Format("{0};{1};{2};{3}", CurrentAlgorithm, CurrentIterations, Convert.ToBase64String(salt), Convert.ToBase64String(hash));
        }

        public static bool CompareHash(string storedHash, string text, out bool needsRehash)
        {
            needsRehash = false;
            var elems = storedHash.Split(';');
            if (elems.Length != 4 || !string.Equals(elems[0], CurrentAlgorithm, StringComparison.Ordinal))
                return false;
            if (!int.TryParse(elems[1], out int iterations) || iterations < 100000 || iterations > 2000000)
                return false;

            byte[] salt;
            byte[] expectedHash;
            try
            {
                salt = Convert.FromBase64String(elems[2]);
                expectedHash = Convert.FromBase64String(elems[3]);
            }
            catch (FormatException)
            {
                return false;
            }
            if (salt.Length < 8 || salt.Length > 64 || expectedHash.Length < 16 || expectedHash.Length > 64)
                return false;

            byte[] actualHash = DeriveSha256(text, salt, iterations, expectedHash.Length);
            bool equal = FixedTimeEquals(actualHash, expectedHash);
            Array.Clear(actualHash, 0, actualHash.Length);
            needsRehash = equal && (iterations != CurrentIterations || salt.Length != CurrentSaltBytes || expectedHash.Length != CurrentHashBytes);
            return equal;
        }

        public static bool CompareLegacyHash(string storedHash, string text)
        {
            var elems = storedHash.Split(';');
            if (elems.Length != 5 || !string.Equals(elems[0], "Rfc2898", StringComparison.Ordinal))
                return false;
            if (!int.TryParse(elems[2], out int iterations) || iterations < 100000 || iterations > 2000000)
                return false;
            if (!int.TryParse(elems[3], out int numBytes) || numBytes < 16 || numBytes > 64 || elems[1].Length < 8 || elems[1].Length > 128)
                return false;

            byte[] expectedHash;
            try { expectedHash = Convert.FromBase64String(elems[4]); }
            catch (FormatException) { return false; }
            if (expectedHash.Length != numBytes)
                return false;

            byte[] salt = Encoding.UTF8.GetBytes(elems[1]);
            using var hasher = new Rfc2898DeriveBytes(text, salt, iterations);
            byte[] actualHash = hasher.GetBytes(numBytes);
            bool equal = FixedTimeEquals(actualHash, expectedHash);
            Array.Clear(actualHash, 0, actualHash.Length);
            return equal;
        }

        private static bool FixedTimeEquals(byte[] left, byte[] right)
        {
            int diff = left.Length ^ right.Length;
            int max = Math.Max(left.Length, right.Length);
            for (int i = 0; i < max; ++i)
            {
                byte l = i < left.Length ? left[i] : (byte)0;
                byte r = i < right.Length ? right[i] : (byte)0;
                diff |= l ^ r;
            }
            return diff == 0;
        }
    }
}

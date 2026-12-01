// Úloha č. 2 – Lúštenie Hillovej šifry (trigramy, kľúč je matica 3×3)
//
// Čo vieme:
//   - Šifruje sa veľká telegrafná abeceda A–Z, počíta sa modulo 26.
//   - Otvorený text sa vždy začínal reťazcom "DRAHYJURAJ".
//
// Myšlienka útoku so známym otvoreným textom:
//   Pri Hillovej šifre platí  C = K · P  (mod 26), kde P je stĺpec troch
//   písmen otvoreného textu a C príslušný stĺpec šifrového textu.
//   Z prvých 9 známych písmen zostavíme tri trigramy, z nich maticu P (3×3)
//   a z prvých 9 písmen šifry maticu C (3×3). Potom:
//                 K = C · P⁻¹ (mod 26)
//   Dešifrovanie celého textu už je  P = K⁻¹ · C.
//
// Niektoré učebnice zapisujú Hillovu šifru s riadkovými vektormi (C = P · K).
// Preto skúsime obe konvencie a ponecháme tú, ktorá správne obnoví "DRAHYJURAJ".

using System.Text;

Console.OutputEncoding = Encoding.UTF8;

const string KnownPlaintext = "DRAHYJURAJ";
string[] ciphertexts =
[
    "BALQTGFGYNFUHVLOIVCGPRZJUTHGWOVWCWAJGWN",
    "PCPOVZOJYEJXJLVINLJMIAVAVEUKZLERO",
    "NMUSMRFJGRWSWVKKDJKYTYTNSVMOJW",
];

for (int i = 0; i < ciphertexts.Length; i++)
{
    Console.WriteLine($"=== Text č. {i + 1} ===");
    var result = HillCracker.Crack(ciphertexts[i], KnownPlaintext);
    if (result is null)
    {
        Console.WriteLine("Kľúč sa nepodarilo určiť (matica P nie je invertovateľná mod 26).");
    }
    else
    {
        Console.WriteLine($"Kľúčová matica K:\n{Matrix3.Format(result.Value.Key)}");
        Console.WriteLine($"Otvorený text: {result.Value.Plaintext}");
    }
    Console.WriteLine();
}


static class HillCracker
{
    const int Size = 3; // trigramy -> matica 3×3

    public static (int[,] Key, string Plaintext)? Crack(string ciphertext, string knownPlaintext)
    {
        int[] cipher = ToNumbers(ciphertext);
        int[] known = ToNumbers(knownPlaintext);

        // Z prvých 9 písmen zostavíme maticu známeho textu P a šifry C.
        // Stĺpec j matice = j-ty trigram (3 písmená pod sebou).
        int[,] plainMatrix = BuildMatrix(known);
        int[,] cipherMatrix = BuildMatrix(cipher);

        int[,]? plainInverse = Matrix3.Inverse(plainMatrix);
        if (plainInverse is null)
        {
            return null;
        }

        // Skúsime stĺpcovú konvenciu C = K·P  aj riadkovú C = P·K
        // a ponecháme kľúč, ktorý správne obnoví známy začiatok textu.
        foreach (int[,] key in new[]
        {
            Matrix3.Multiply(cipherMatrix, plainInverse),  // K = C · P⁻¹
            Matrix3.Multiply(plainInverse, cipherMatrix),  // K = P⁻¹ · C (riadková konvencia)
        })
        {
            int[,]? keyInverse = Matrix3.Inverse(key);
            if (keyInverse is null)
            {
                continue;
            }

            string plaintext = Decrypt(cipher, keyInverse);
            if (plaintext.StartsWith(knownPlaintext))
            {
                return (key, plaintext);
            }
        }

        return null;
    }

    /// <summary>Dešifruje celý text: každý trigram vynásobíme inverznou maticou kľúča.</summary>
    static string Decrypt(int[] cipher, int[,] keyInverse)
    {
        var plaintext = new StringBuilder();
        for (int start = 0; start + Size <= cipher.Length; start += Size)
        {
            int[] block = [cipher[start], cipher[start + 1], cipher[start + 2]];
            int[] decrypted = Matrix3.MultiplyVector(keyInverse, block);
            foreach (int value in decrypted)
            {
                plaintext.Append((char)('A' + value));
            }
        }
        return plaintext.ToString();
    }

    /// <summary>Prvých 9 čísel usporiada do matice 3×3 po stĺpcoch (stĺpec = trigram).</summary>
    static int[,] BuildMatrix(int[] numbers)
    {
        var matrix = new int[Size, Size];
        for (int column = 0; column < Size; column++)
        {
            for (int row = 0; row < Size; row++)
            {
                matrix[row, column] = numbers[column * Size + row];
            }
        }
        return matrix;
    }

    static int[] ToNumbers(string text) =>
        text.Select(ch => ch - 'A').ToArray();
}


/// <summary>Operácie s maticami 3×3 v aritmetike modulo 26.</summary>
static class Matrix3
{
    const int Modulus = 26;

    public static int[,] Multiply(int[,] a, int[,] b)
    {
        var result = new int[3, 3];
        for (int row = 0; row < 3; row++)
        {
            for (int column = 0; column < 3; column++)
            {
                int sum = 0;
                for (int k = 0; k < 3; k++)
                {
                    sum += a[row, k] * b[k, column];
                }
                result[row, column] = Mod(sum);
            }
        }
        return result;
    }

    public static int[] MultiplyVector(int[,] matrix, int[] vector)
    {
        var result = new int[3];
        for (int row = 0; row < 3; row++)
        {
            int sum = 0;
            for (int k = 0; k < 3; k++)
            {
                sum += matrix[row, k] * vector[k];
            }
            result[row] = Mod(sum);
        }
        return result;
    }

    /// <summary>Inverzná matica modulo 26, alebo null ak neexistuje.</summary>
    public static int[,]? Inverse(int[,] m)
    {
        int determinant = Mod(
            m[0, 0] * (m[1, 1] * m[2, 2] - m[1, 2] * m[2, 1])
          - m[0, 1] * (m[1, 0] * m[2, 2] - m[1, 2] * m[2, 0])
          + m[0, 2] * (m[1, 0] * m[2, 1] - m[1, 1] * m[2, 0]));

        int? determinantInverse = ModInverse(determinant);
        if (determinantInverse is null)
        {
            return null; // determinant nie je nesúdeliteľný s 26 -> inverzia neexistuje
        }

        // Adjungovaná matica (transponovaná matica kofaktorov).
        var cofactor = new int[3, 3];
        for (int row = 0; row < 3; row++)
        {
            for (int column = 0; column < 3; column++)
            {
                int minor = Minor(m, row, column);
                int sign = ((row + column) % 2 == 0) ? 1 : -1;
                cofactor[column, row] = Mod(sign * minor); // rovno transponujeme
            }
        }

        var inverse = new int[3, 3];
        for (int row = 0; row < 3; row++)
        {
            for (int column = 0; column < 3; column++)
            {
                inverse[row, column] = Mod(cofactor[row, column] * determinantInverse.Value);
            }
        }
        return inverse;
    }

    /// <summary>Determinant podmatice 2×2, ktorá vznikne vynechaním daného riadka a stĺpca.</summary>
    static int Minor(int[,] m, int skipRow, int skipColumn)
    {
        int[] values = new int[4];
        int index = 0;
        for (int row = 0; row < 3; row++)
        {
            for (int column = 0; column < 3; column++)
            {
                if (row != skipRow && column != skipColumn)
                {
                    values[index++] = m[row, column];
                }
            }
        }
        return values[0] * values[3] - values[1] * values[2];
    }

    /// <summary>Multiplikatívna inverzia čísla modulo 26 (rozšírený Euklidov algoritmus).</summary>
    static int? ModInverse(int value)
    {
        value = Mod(value);
        for (int candidate = 1; candidate < Modulus; candidate++)
        {
            if (Mod(value * candidate) == 1)
            {
                return candidate;
            }
        }
        return null;
    }

    static int Mod(int value) => ((value % Modulus) + Modulus) % Modulus;

    public static string Format(int[,] m)
    {
        var builder = new StringBuilder();
        for (int row = 0; row < 3; row++)
        {
            builder.Append("  [ ");
            for (int column = 0; column < 3; column++)
            {
                builder.Append($"{m[row, column],2} ");
            }
            builder.AppendLine("]");
        }
        return builder.ToString().TrimEnd();
    }
}

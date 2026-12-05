using System.Text;

record User(string File, string Login, string Salt, byte[] TargetHash)
{
    public byte[] SaltBytes { get; } = Encoding.UTF8.GetBytes(Salt);
}

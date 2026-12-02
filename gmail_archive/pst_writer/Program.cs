// Gmail Backupper adapter: real Unicode PST, not a renamed archive.
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using MimeKit;
using PstBuilder;
using PstBuilder.Eml;
using PstBuilder.Ltp;
using PstBuilder.Messaging;

// Stable application-owned property set, independent of the mailbox/host.
// Use a string-named property under a custom GUID so each nonempty PST part
// has populated Entry, GUID and String streams in its Name-to-ID map.
var archivePropertySet = new Guid("c14b25b7-8342-4c62-9dbb-67bd8e83f5a1");

const int MaxRaw = 150 * 1024 * 1024;
const int MaxMeta = 1024 * 1024;
// Leave headroom below the upstream AMap capacity; large messages may cross
// the roll threshold. The independent Python verifier enforces the hard limit.
const long PartBytes = 2500L * 1024 * 1024;
try
{
    if (args.Length != 1 || !Path.IsPathFullyQualified(args[0]) ||
        !Directory.Exists(args[0]) || Directory.EnumerateFiles(args[0], "*.pst").Any())
        return 2;
    using var input = new BinaryReader(Console.OpenStandardInput());
    using var export = Pst.CreateSplit(Path.Combine(args[0], "mailbox.pst"), PartBytes,
                                      storeDisplayName: "Gmail Backupper", queueCapacity: 1);
    var folders = new HashSet<string> {"Inbox","Sent","Drafts","Trash","Spam","Archive"};
    long count = 0;
    while (true)
    {
        int length = input.ReadInt32();
        if (length == 0) break;
        if (length < 0 || length > MaxMeta) throw new InvalidDataException();
        byte[] header = input.ReadBytes(length);
        if (header.Length != length) throw new EndOfStreamException();
        using var document = JsonDocument.Parse(header);
        var meta = document.RootElement;
        string id = meta.GetProperty("gmail_id").GetString()!;
        string nonce = meta.GetProperty("nonce").GetString()!;
        string folder = meta.GetProperty("folder").GetString()!;
        int size = meta.GetProperty("byte_size").GetInt32();
        if (!Regex.IsMatch(id, @"^[A-Za-z0-9_-]{4,128}$") ||
            !Regex.IsMatch(nonce, @"^[a-f0-9]{32}$") || !folders.Contains(folder) ||
            size < 1 || size > MaxRaw) throw new InvalidDataException();
        byte[] raw = input.ReadBytes(size);
        if (raw.Length != size ||
            !String.Equals(Convert.ToHexString(SHA256.HashData(raw)),
                meta.GetProperty("sha256").GetString(), StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException();
        using var stream = new MemoryStream(raw, writable: false);
        var mime = MimeMessage.Load(stream);
        var received = DateTimeOffset.FromUnixTimeMilliseconds(meta.GetProperty("internal_ms").GetInt64()).UtcDateTime;
        var labels = meta.GetProperty("labels").EnumerateArray().Select(v => v.GetString()).ToHashSet();
        var item = EmlMapper.ToMessageItem(mime, receivedUtc: received,
            sentUtc: mime.Date == default ? received : mime.Date.UtcDateTime,
            flags: labels.Contains("UNREAD") ? 0 : PropertyTags.MsgFlagRead);
        // Keep the source identity as a real MAPI named property. With plain
        // IPM.Note messages alone, PstBuilder 1.3.0 can emit an empty Name-to-ID
        // map that the independent libpff reader rejects at open time.
        // Every item carries the same property definition, so every nonempty
        // split part receives its own valid mapping without dummy mail.
        item.NamedProperties.Add(NamedProperty.String(archivePropertySet,
            "GmailMessageId", PropertyType.String, Encoding.Unicode.GetBytes(id)));
        if (!String.IsNullOrEmpty(mime.MessageId))
            item.Properties.Add(Property.Unicode(0x1035, "<" + mime.MessageId.Trim('<','>') + ">"));
        foreach (var bcc in mime.Bcc.Mailboxes)
            item.Recipients.Add(new RecipientItem { DisplayName = bcc.Name ?? bcc.Address,
                EmailAddress = bcc.Address, AddressType = "SMTP", RecipientType = 3 });
        // The upstream EML adapter handles MIME parts and CID resources but
        // does not map message/rfc822 attachments. Retain them as EML files.
        foreach (var nested in mime.Attachments.OfType<MessagePart>())
        {
            using var buffer = new MemoryStream();
            var attachedMessage = nested.Message ?? throw new InvalidDataException();
            attachedMessage.WriteTo(buffer);
            item.Attachments.Add(new AttachmentItem {
                FileName = nested.ContentDisposition?.FileName ?? "attached-message.eml",
                MimeType = "message/rfc822", Content = buffer.ToArray()
            });
        }
        // Keep the entire original MIME, including fields not representable in
        // Outlook's native model. A separate reader checks every original SHA.
        string prefix = "GB-" + nonce + "-" + id;
        if (item.Attachments.Any(a => a.FileName.StartsWith("GB-" + nonce + "-", StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException();
        item.Attachments.Add(new AttachmentItem { FileName = prefix + ".eml", MimeType = "message/rfc822", Content = raw });
        item.Attachments.Add(new AttachmentItem { FileName = prefix + ".json", MimeType = "application/json", Content = header });
        export.AddMessage("Gmail Backupper/" + folder, item);
        count++;
    }
    if (input.BaseStream.ReadByte() != -1) throw new InvalidDataException();
    var result = export.Complete();
    if (count < 1 || result.Parts.Count < 1) return 3;
    return 0;
}
catch (Exception)
{
    // Do not emit MIME content, file paths, headers, or credentials to logs.
    Console.Error.WriteLine("PST conversion failed.");
    return 1;
}

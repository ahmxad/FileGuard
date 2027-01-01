using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace FileGuard
{
    internal enum Operation : byte
    {
        Status, ReadLog,
        SetPassword, ChangePassword, SetPopup,
        Protect, Unprotect, Check, UnprotectAll, Recover,
        Delete, Rename, Move, Replace, Add
    }

    internal sealed class Request
    {
        public Operation Operation;
        public string Password = "";

        /// <summary>New password, new name, destination folder, replacement file or on/off, by operation.</summary>
        public string Argument = "";
        public List<string> Paths = new List<string>();
    }

    internal sealed class Reply
    {
        public bool Ok;
        public string Message = "";

        /// <summary>Details: one line per failed item, or the data that was asked for.</summary>
        public List<string> Lines = new List<string>();
    }

    /// <summary>Length-prefixed messages. The service reads these from any local user, so sizes are bounded.</summary>
    internal static class Messages
    {
        public const string PipeName = "FileGuard";
        private const int MaxBytes = 16 * 1024 * 1024;
        private const int TimeoutMilliseconds = 10000;

        public static void Write(Stream stream, Request request)
        {
            WriteFrame(stream, delegate (BinaryWriter writer)
            {
                writer.Write((byte)request.Operation);
                writer.Write(request.Password);
                writer.Write(request.Argument);
                WriteList(writer, request.Paths);
            });
        }

        public static Request ReadRequest(Stream stream)
        {
            BinaryReader reader = ReadFrame(stream, TimeoutMilliseconds);
            return new Request
            {
                Operation = (Operation)reader.ReadByte(),
                Password = reader.ReadString(),
                Argument = reader.ReadString(),
                Paths = ReadList(reader)
            };
        }

        public static void WriteProgress(Stream stream, string text)
        {
            WriteFrame(stream, delegate (BinaryWriter writer)
            {
                writer.Write(false);
                writer.Write(text);
            });
        }

        public static void Write(Stream stream, Reply reply)
        {
            WriteFrame(stream, delegate (BinaryWriter writer)
            {
                writer.Write(true);
                writer.Write(reply.Ok);
                writer.Write(reply.Message);
                WriteList(writer, reply.Lines);
            });
        }

        /// <summary>Waits for the final reply, passing on progress texts that arrive before it.</summary>
        public static Reply ReadReply(Stream stream, Action<string> progress)
        {
            while (true)
            {
                BinaryReader reader = ReadFrame(stream, -1);
                if (reader.ReadBoolean())
                    return new Reply { Ok = reader.ReadBoolean(), Message = reader.ReadString(), Lines = ReadList(reader) };
                string text = reader.ReadString();
                if (progress != null) progress(text);
            }
        }

        private static void WriteList(BinaryWriter writer, List<string> list)
        {
            writer.Write(list.Count);
            foreach (string item in list) writer.Write(item);
        }

        private static List<string> ReadList(BinaryReader reader)
        {
            int count = reader.ReadInt32();
            List<string> list = new List<string>();
            for (int i = 0; i < count; i++) list.Add(reader.ReadString());
            return list;
        }

        private static void WriteFrame(Stream stream, Action<BinaryWriter> write)
        {
            MemoryStream body = new MemoryStream();
            body.Write(new byte[4], 0, 4);
            write(new BinaryWriter(body, Encoding.UTF8));
            byte[] bytes = body.ToArray();
            BitConverter.GetBytes(bytes.Length - 4).CopyTo(bytes, 0);

            IAsyncResult pending = stream.BeginWrite(bytes, 0, bytes.Length, null, null);
            if (!pending.AsyncWaitHandle.WaitOne(TimeoutMilliseconds, false)) Abandon(stream);
            stream.EndWrite(pending);
        }

        private static BinaryReader ReadFrame(Stream stream, int timeout)
        {
            int length = BitConverter.ToInt32(ReadBytes(stream, 4, timeout), 0);
            if (length < 1 || length > MaxBytes) throw new InvalidDataException("Bad message length.");
            return new BinaryReader(new MemoryStream(ReadBytes(stream, length, timeout)), Encoding.UTF8);
        }

        private static byte[] ReadBytes(Stream stream, int count, int timeout)
        {
            byte[] buffer = new byte[count];
            for (int done = 0; done < count;)
            {
                IAsyncResult pending = stream.BeginRead(buffer, done, count - done, null, null);
                if (!pending.AsyncWaitHandle.WaitOne(timeout, false)) Abandon(stream);
                int read = stream.EndRead(pending);
                if (read == 0) throw new EndOfStreamException("The connection was closed.");
                done += read;
            }
            return buffer;
        }

        private static void Abandon(Stream stream)
        {
            stream.Close();
            throw new IOException("The other side stopped responding.");
        }
    }
}

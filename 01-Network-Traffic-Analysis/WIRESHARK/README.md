
# Network Traffic Analysis with Wireshark

*Exploring network conversations and suspicious HTTP traffic*

**Wireshark | Network Analysis | SOC Core Skills**

## Overview

After working with TCPDump, I wanted to see how Wireshark could help me understand network traffic more easily.

For this lab, I used `magnitude_1hr.pcap`, the same capture from my previous TCPDump exercise in Antisyphon's **SOC Core Skills in the Age of AI** course.

This was a guided lab, but I wanted to understand the reasoning behind each step instead of just following instructions.

My goal was to learn how to go from thousands of packets to a specific conversation, examine what was being exchanged, and recognize information that might need further investigation.

---

## Exploring the Traffic

I started by opening the PCAP in Wireshark.

One thing I noticed was how much easier it was to explore packet information compared to using TCPDump. I could select a packet and see its details and raw bytes without reading everything in the terminal.

![Wireshark Interface](screenshots/01-Wireshark-Interface.png)

The capture contained **35,462 packets**. Looking through them one by one wasn't a useful starting point.

I opened **Statistics → Protocol Hierarchy** to get a general overview of the traffic.

![Protocol Hierarchy](screenshots/02-Protocol-Hierarchy.png)

Most of the traffic was IPv4, but I could also see IPv6 and other protocols.

Next, I checked **Statistics → HTTP → Requests** to see which web resources appeared in the capture.

![HTTP Requests](screenshots/03-HTTP-Requests.png)

I noticed several HTTP hosts, including `wilfredcostume.bamoon.com`, which had a request to `/themes/index.php` with a long value in the URL.

At this point, I didn't know whether the request was suspicious. I wanted to understand which computers were responsible for the traffic before making any assumptions.

---

## Finding a Conversation to Investigate

Instead of checking every packet, I opened **Statistics → Conversations** and sorted the IPv4 conversations by packet count.

This helped me answer a simple question: **Which computers were communicating the most?**

![IP Conversations](screenshots/04-IP-Conversations.png)

One conversation stood out:

| Information | Result |
|---|---|
| Internal IP | `192.168.99.52` |
| External IP | `68.183.138.51` |
| Packets | 29,605 |
| Data exchanged | Approximately 25 MB |
| Duration | Approximately 59 minutes |

These two computers accounted for about **83% of the packets** in the capture.

That didn't necessarily mean something malicious was happening. A normal download can also generate a lot of traffic, but it gave me a useful place to start.

I selected the conversation and used **Apply as Filter → Selected → A ↔ B**.

![Conversation Filter](screenshots/05-Conversation-Filter.png)

Wireshark automatically generated this filter:

```text
ip.addr == 192.168.99.52 && ip.addr == 68.183.138.51
```

Now I could focus on traffic between these two computers without seeing unrelated packets.

While reviewing the filtered results, I found an HTTP GET request in **frame 91**.

I wanted to know what the server sent back.

---

## Investigating the HTTP Response

I selected frame 91 and used **Follow → TCP Stream**.

This was useful because the data from a connection can be divided across multiple packets. Instead of reading them separately, Wireshark reconstructed the request and response together.

![Follow TCP Stream](screenshots/06-Follow-TCP-Stream.png)

The server returned an `HTTP/1.1 200 OK` response.

Inside the response, I found PowerShell-related instructions:

```powershell
New-Object IO.MemoryStream
[Convert]::FromBase64String(...)
```

There was also a long encoded string starting with `H4sI...`.

I learned that `FromBase64String` converts Base64 text into bytes, while `MemoryStream` allows data to be handled in memory. The string prefix is also commonly associated with GZIP-compressed data.

Finding this inside an HTTP response was unusual enough to investigate further. However, the PCAP alone couldn't tell me whether the computer actually executed the code.

---

## Working with Display Filters

The course also introduced filters for specific protocols.

I tried `llmnr` first and found **274 matching packets**, including name-resolution queries from computers on the local network.

```text
llmnr
```

![LLMNR Filter](screenshots/07.1-LLMNR-Filter.png)

Next, I tried `ipv6`, which displayed **921 packets** containing different protocols, including ICMPv6, mDNS, and LLMNR.

```text
ipv6
```

![IPv6 Filter](screenshots/07.2-IPv6-Filter.png)

These exercises weren't about finding an attack. They helped me understand that I could search for traffic by protocol instead of always needing an IP address.

The filter I choose depends on what I'm trying to find.

---

## Looking for the Same Pattern

After finding `New-Object` in one TCP stream, I wanted to know whether the same text appeared elsewhere in the capture.

Instead of opening every connection manually, I used a content filter:

```text
http contains "New-Object"
```

![HTTP Content Filter](screenshots/08-HTTP-Content-Filter.png)

Wireshark returned **103 matching packets**.

The visible results were HTTP responses from `68.183.138.51` to `192.168.99.52`.

This showed that the same pattern appeared repeatedly, although 103 matching packets don't necessarily mean 103 separate attacks.

I wanted to check what Wireshark was actually finding, so I opened one of the matching packets.

![Suspicious HTTP Packet](screenshots/09-Suspicious-HTTP-Packet.png)

In **frame 375**, under **Line-based text data**, I found the same PowerShell-related instructions and the beginning of the encoded string.

This confirmed what the filter was matching.

I also learned that it's important to inspect the results of a search instead of relying only on the number of matches.

---

## Findings

By the end of the lab, I had identified an HTTP conversation between `192.168.99.52` and `68.183.138.51` containing PowerShell-related instructions and Base64-encoded data.

The same `New-Object` pattern appeared in **103 HTTP packets**.

This was worth investigating, but I couldn't confirm whether the code was executed or whether the computer was infected. That would require more evidence, such as Windows event logs or endpoint security information.

---

## What I Learned

Before this lab, I thought Wireshark was mainly a visual version of TCPDump.

Now I understand how its different features can work together during an investigation.

Conversations helped me decide where to look, filters helped me focus on the traffic I needed, and Follow TCP Stream helped me understand what the computers were exchanging.

**My biggest takeaway is that I don't need to read every packet. I need to understand what I'm looking for, why I'm using a particular tool, and what the results actually tell me.**

---

## Tools & Environment

- Wireshark
- Windows lab environment
- `magnitude_1hr.pcap`

## Acknowledgment

This project was completed as part of **SOC Core Skills in the Age of AI** by Antisyphon Training.

The PCAP and original exercises were provided through the course. The screenshots and explanations document my learning process.

The original PCAP is not included in this repository.


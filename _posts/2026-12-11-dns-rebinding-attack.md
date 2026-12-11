---
title: "DNS Rebinding Attack"
date: 2026-12-11 00:00:00 +0700
categories: [Blog, Web Security]
tags: [DNS, DNS Rebinding, SSRF, Web Security]
---

Giả sử có một trang web cho phép upload file thông qua URL. Khi người dùng gửi request:

```http
POST /api/v3/upload HTTP/1.1
Content-Type: application/json

{"file_url": "http://localhost/secret.txt"}
```

Request đi qua reverse proxy trước khi tới server. Proxy kiểm tra URL theo các cách như:

- **Scheme:** chỉ cho phép `http` và `https`.
- **Host:** chặn `localhost`; phân giải DNS rồi chặn nếu địa chỉ IP thuộc mạng nội bộ hoặc dải IP private.

Kết quả là request bị từ chối:

```text
requests to localhost not allowed
```

## Máy tính tìm IP của một domain như thế nào?

Khi truy cập `google.com`, máy tính cần biết địa chỉ IP tương ứng vì kết nối mạng sử dụng địa chỉ IP.

![Minh họa quá trình phân giải DNS](/assets/img/dns-rebinding-attack/dns-resolution-notes.png)

Quá trình phân giải DNS thường diễn ra như sau:

1. Browser kiểm tra DNS cache của nó, rồi các nguồn trên máy như `/etc/hosts`; router hoặc ISP cũng có thể có cache.
2. Nếu không tìm thấy kết quả, browser yêu cầu hệ điều hành phân giải DNS.
3. Máy tính hoặc router gửi DNS query đến Recursive DNS Resolver đã được cấu hình.
4. Nếu resolver chưa có câu trả lời trong cache, nó truy vấn DNS hierarchy: Root DNS → TLD → Authoritative DNS.
   - Resolver hỏi Root name server về name server của TLD `.com`.
   - Sau khi biết TLD server, resolver hỏi server `.com` để lấy danh sách Authoritative Name Server của `google.com`.
   - Resolver hỏi Authoritative DNS Server để lấy địa chỉ IP của `google.com`.
   - Resolver cache câu trả lời rồi gửi IP về cho browser.
5. Client sử dụng địa chỉ IP để kết nối đến server.

![Các bước phân giải DNS](/assets/img/dns-rebinding-attack/dns-resolution-flow.png)

## DNS rebinding

Vậy tại sao ở kịch bản thứ ba, reverse proxy phân giải domain ra `172.217.194.138`, nhưng server lại phân giải ra `127.0.0.1`?

DNS có nhiều loại record. Một loại phổ biến là **A record**, dùng để phân giải domain name thành địa chỉ IPv4. Recursive DNS Resolver cache record này theo TTL (*Time To Live*). Khi TTL hết hạn, cache entry không còn hợp lệ và resolver phải phân giải lại domain.

![Các kịch bản reverse proxy và DNS rebinding](/assets/img/dns-rebinding-attack/dns-rebinding-scenarios.png)

Trong ví dụ này, client gửi host `7f000001.acd9c28a.rbndr.us` đến reverse proxy. Lần phân giải đầu tiên trả về IP public `172.217.194.138`; resolver cache kết quả với TTL một giây. Sau khi TTL hết hạn, hostname được rebinding sang `127.0.0.1`. Nếu server phân giải lại hostname sau khi cache hết hạn và tin request từ reverse proxy mà không tự kiểm tra địa chỉ đích, nó có thể truy cập dịch vụ localhost.

Có thể dùng [Rebinder](https://lock.cmpxchg8b.com/rebinder.html) để tạo domain luân phiên giữa hai địa chỉ IP. Hostname sẽ phân giải ngẫu nhiên thành một trong hai IP đã nhập.

![Kết quả nslookup với rbndr.us](/assets/img/dns-rebinding-attack/rbndr-nslookup.png)

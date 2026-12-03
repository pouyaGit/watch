#!/usr/bin/env python3
import imaplib, email, re, sys

# Read password from .env
pw = None
with open('/root/.hermes/.env') as f:
    for line in f:
        if line.startswith('EMAIL_PASSWORD='):
            pw = line.strip().split('=', 1)[1]
            break

mail = imaplib.IMAP4_SSL('imap.gmail.com', 993)
mail.login('pouya.behnia@gmail.com', pw)
mail.select('INBOX')

# Search for recent emails (last 10)
status, data = mail.search(None, 'ALL')
all_ids = data[0].split()
recent = all_ids[-10:]

for num in recent:
    status, msg_data = mail.fetch(num, '(RFC822)')
    msg = email.message_from_bytes(msg_data[0][1])
    subject = msg['Subject'] or ''
    sender = msg['From'] or ''
    
    body = ''
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == 'text/plain':
                body = part.get_payload(decode=True).decode('utf-8', errors='replace')
                break
    else:
        body = msg.get_payload(decode=True).decode('utf-8', errors='replace') if msg.get_payload(decode=True) else ''
    
    # Look for OTP codes (4-6 digit numbers in context of verification/code)
    otps = re.findall(r'(?:code|otp|verification|pin|token)[:\s]*(\d{4,6})', body + ' ' + subject, re.I)
    if not otps:
        otps = re.findall(r'\b(\d{4,6})\b', body + ' ' + subject)
    
    print(f"From: {sender[:50]}")
    print(f"Subject: {subject[:60]}")
    if otps:
        print(f"  OTP: {otps[:3]}")
    print()

mail.logout()

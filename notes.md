message-integrity

- while calculating the hmac-sha1:
  - the Length field of the STUN message header is adjusted to point to the end of the MESSAGE-INTEGRITY attribute.
  - dummy value is inserted
- once calculated:
  - length field is updated to length of the entire message
  - value is updated
- while verifying:
  - length field of stun msg set to point to the end of the message-integrity attribute prior to calculating the stun message
  - required as the fingerprint and message-integrity256 attrs may appear after the message-integrity attr  

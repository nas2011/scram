import encoding.base64
import expect show *

import ..src.scram

main:
  10.repeat: | size/int |
    data := ByteArray size: it
    encoded := base64.encode data
    padded := add-padding (remove-padding encoded)
    expect-equals encoded padded
    expect-equals data (base64.decode padded)

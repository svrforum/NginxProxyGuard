const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/**
 * The address in a support code of the block page (nginx/html/403.html makes
 * it: address bytes and a check byte in base 32), or null when the text is not
 * one. A code read out loud may arrive in lower case, without dashes, or with
 * O and I for 0 and 1.
 */
export function addressFromSupportCode(text: string): string | null {
  const code = text.toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  if (code.length !== 8 && code.length !== 28) return null;
  let bits = '';
  for (const char of code) {
    const value = ALPHABET.indexOf(char);
    if (value < 0) return null;
    bits += value.toString(2).padStart(5, '0');
  }
  const bytes = Array.from({ length: Math.floor(bits.length / 8) }, (_, i) => parseInt(bits.slice(i * 8, i * 8 + 8), 2));
  const check = bytes.pop();
  if (bytes.reduce((sum, byte) => (sum * 31 + byte + 7) & 255, 0) !== check) return null;
  if (bytes.length === 4) return bytes.join('.');
  return Array.from({ length: 8 }, (_, i) => ((bytes[i * 2] << 8) | bytes[i * 2 + 1]).toString(16)).join(':');
}

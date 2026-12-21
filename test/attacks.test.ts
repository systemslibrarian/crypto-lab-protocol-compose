import { describe, expect, it } from 'vitest';
import { createSuite, sealEtM, sealMtE, utf8 } from '../src/compose';
import {
  createMtEPaddingOracle,
  etmRejectsTampering,
  recoverMtEPlaintext,
  tlsEvolutionNotes,
} from '../src/attacks';

describe('MtE padding oracle', () => {
  it.each([
    'pay=bob;amt=1337',
    'transfer=2500&to=alice',
    'hi',
  ])('recovers the plaintext of %j with no key', async (message) => {
    const suite = await createSuite();
    const packet = await sealMtE(suite, message);
    const oracle = createMtEPaddingOracle(suite);
    const result = await recoverMtEPlaintext(packet, oracle);
    const recovered = new TextDecoder().decode(result.recovered.slice(0, utf8(message).length));
    expect(recovered).toBe(message);
    expect(result.queries).toBeGreaterThan(0);
  });
});

describe('EtM closes the oracle', () => {
  it('rejects tampering at the MAC, before decryption', async () => {
    const suite = await createSuite();
    const packet = await sealEtM(suite, 'pay=bob;amt=1337');
    expect(await etmRejectsTampering(suite, packet)).toBe(true);
  });
});

describe('TLS timeline data', () => {
  it('separates TLS 1.0 implicit-IV risk from the TLS 1.1 explicit-IV fix', () => {
    const notes = tlsEvolutionNotes();
    expect(notes.map((n) => n.version)).toEqual(['TLS 1.0', 'TLS 1.1 / 1.2', 'TLS 1.3']);
    expect(notes.map((n) => n.safety)).toEqual(['danger', 'warn', 'safe']);
    expect(notes[0].composition).toContain('previous record');
    expect(notes[0].failureOrWin).toContain('BEAST');
    expect(notes[1].composition).toContain('explicit IV');
    expect(notes[1].composition).toContain('Eligible CBC suites can negotiate Encrypt-then-MAC');
    expect(notes[1].composition).toContain('TLS 1.2 also supports AEAD suites');
    expect(notes[1].failureOrWin).toContain('Legacy CBC suites using MAC-then-Encrypt still carry timing risk');
    expect(notes[1].lesson).toContain('negotiated cipher suite and extensions');
    expect(notes[2].composition).toContain('All protected records use AEAD');
    expect(notes[2].lesson).toContain('Early data (0-RTT) still requires separate replay safeguards');
    for (const note of notes) {
      expect(note.version).toBeTruthy();
      expect(note.lesson).toBeTruthy();
    }
  });
});

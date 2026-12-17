import { describe, expect, it } from 'vitest';
import { formatImageRef, registryRepository } from '../../src/shared/image-ref.js';

describe('image-ref', () => {
  it('formats name:tag', () => {
    expect(formatImageRef({ name: 'nginx', tag: '1.19' })).toBe('nginx:1.19');
  });

  it('prefixes official images with library/', () => {
    expect(registryRepository('nginx')).toBe('library/nginx');
  });

  it('leaves namespaced images untouched', () => {
    expect(registryRepository('bitnami/nginx')).toBe('bitnami/nginx');
  });
});

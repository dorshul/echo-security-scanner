export interface ImageRef {
  name: string;
  tag: string;
}

export function formatImageRef(ref: ImageRef): string {
  return `${ref.name}:${ref.tag}`;
}

/**
 * Docker Hub repository path for an image name. Official images (no namespace)
 * live under `library/`, in both the registry URL and the token scope.
 */
export function registryRepository(name: string): string {
  return name.includes('/') ? name : `library/${name}`;
}

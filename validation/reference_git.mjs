export function referenceFetchArgs(root, commit) {
  return ['-c', 'protocol.file.allow=always', 'fetch', '--update-shallow', '--no-tags', root, commit];
}

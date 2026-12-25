# Tag of an image that Docker builds on the server: a hash of the names and contents of the files it is built from.
# Docker builds only when the tag is missing, so a tag changed by hand could be forgotten and the old image would keep running.
{ lib }:
dir: files:
builtins.substring 0 12 (builtins.hashString "sha256"
  (lib.concatMapStrings (f: "${f} ${builtins.hashFile "sha256" (dir + "/${f}")}\n") files))

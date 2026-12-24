# paths

Learning paths that group rooms in order (DESIGN §9.3). One YAML file per path,
`<path id>.yaml`, shown at `/paths/<path id>/`:

```yaml
format: 1
id: beginner            # = the file name
title: Beginner path
summary: One or two plain sentences.
rooms:                  # in order; a path only suggests, no room is locked
  - fundamentals/what-is-a-cve   # a room file in content/<folder>/
  - CVE-2021-41773               # a CVE room at /room/<CVE ID>/
```

The site build refuses a path with an unknown key or a room that does not exist.

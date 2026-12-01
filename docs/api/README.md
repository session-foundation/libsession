# Documentation Website

# Getting Started

## Writing Documentation

The [api-to-markdown.py](./api-to-markdown.py) script parses specially formatted docstring comments to generate API documentation. We parse the file looking for `///` comment blocks beginning with `/// API: <category>/<name>`. You can read more about the format in the script itself.

## Install dependencies

```sh
pip install -r requirements.txt
```

## Building

Building happens in the `dist` directory.

```sh
make build-all
```

## Hosting

```sh
# Serve the API documentation on localhost:8001
make serve-cpp
```

## Developing

> [!WARNING]
>  Any changes to `dist` directory will be hot-reloaded but are not tracked by git.

```sh
# Serve the API documentation with the mkdocs development server
make dev-cpp
```

# Resources

- [Material for MkDocs](https://squidfunk.github.io/mkdocs-material/)
- [MkDocs](https://www.mkdocs.org/)

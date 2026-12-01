HPP_FILES = $(wildcard ../../include/session/config/*.hpp ../../include/session/config/*/*.hpp)

.PHONY: clean
clean:
	rm -rf ./dist

.PHONY: build-hpp
build-hpp:
	./make-docs.sh dist/libsession-util-cpp $(HPP_FILES)

.PHONY: build-all
build-all: build-hpp

.PHONY: serve-cpp
serve-cpp:
	cd dist/libsession-util-cpp/site && python -m http.server 8001 && cd -

# Developer commands: Build and serve a site inside of dist/ using the mkdocs development server.
# NOTE: Any changes to dist/ will be hot-reloaded but are not tracked by git.

.PHONY: dev-cpp
dev-cpp: build-hpp
	cd dist/libsession-util-cpp && mkdocs serve && cd -

#include "nix/util/source-path.hh"

namespace nix {

namespace {

struct RewritingSourceAccessor : SourceAccessor
{
private:
    void anchor() override {}

public:
    ref<SourceAccessor> base;
    std::map<CanonPath, std::optional<SourcePath>> replacements;

    RewritingSourceAccessor(ref<SourceAccessor> base, std::map<CanonPath, std::optional<SourcePath>> replacements)
        : base(std::move(base))
        , replacements(std::move(replacements))
    {
        displayPrefix.clear();
    }

    const std::optional<SourcePath> * replacement(const CanonPath & path) const
    {
        auto i = replacements.find(path);
        return i == replacements.end() ? nullptr : &i->second;
    }

    void readFile(const CanonPath & path, Sink & sink, fun<void(uint64_t)> sizeCallback) override
    {
        if (auto changed = replacement(path)) {
            if (!*changed)
                throw FileNotFound("path '%s' does not exist", showPath(path));
            return (*changed)->readFile(sink, sizeCallback);
        }
        base->readFile(path, sink, sizeCallback);
    }

    std::optional<Stat> maybeLstat(const CanonPath & path) override
    {
        if (auto changed = replacement(path))
            return *changed ? (*changed)->maybeLstat() : std::nullopt;
        return base->maybeLstat(path);
    }

    DirEntries readDirectory(const CanonPath & path) override
    {
        auto result = base->readDirectory(path);
        for (auto & [changedPath, source] : replacements) {
            if (changedPath.parent() != std::optional{path})
                continue;
            auto name = std::string(*changedPath.baseName());
            if (source)
                result.insert_or_assign(name, source->lstat().type);
            else
                result.erase(name);
        }
        return result;
    }

    std::string readLink(const CanonPath & path) override
    {
        if (auto changed = replacement(path)) {
            if (!*changed)
                throw FileNotFound("path '%s' does not exist", showPath(path));
            return (*changed)->readLink();
        }
        return base->readLink(path);
    }

    std::string showPath(const CanonPath & path) override
    {
        if (auto changed = replacement(path); changed && *changed)
            return (*changed)->to_string();
        return base->showPath(path);
    }
};

} // namespace

ref<SourceAccessor>
makeRewritingSourceAccessor(ref<SourceAccessor> base, std::map<CanonPath, std::optional<SourcePath>> replacements)
{
    return make_ref<RewritingSourceAccessor>(std::move(base), std::move(replacements));
}

} // namespace nix

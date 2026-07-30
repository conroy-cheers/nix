#include "nix/cmd/command.hh"
#include "nix/cmd/common-eval-args.hh"
#include "nix/expr/eval-inline.hh"
#include "nix/main/common-args.hh"
#include "nix/main/shared.hh"
#include "nix/store/globals.hh"
#include "nix/store/derivations.hh"
#include "nix/store/sqlite.hh"
#include "nix/store/store-api.hh"
#include "nix/util/file-system.hh"
#include "nix/util/hash.hh"
#include "nix/util/users.hh"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <map>
#include <set>
#include <unordered_map>
#include <utility>

namespace nix {

namespace {

struct StoredDependency
{
    EvalDependency dependency;
    std::string fingerprint;
    std::optional<std::string> structuralFingerprint;
    bool own = false;
};

struct CachedNode
{
    nlohmann::json value;
    EvalDependencies dependencies;
    EvalDependencies ownDependencies;
    std::vector<StoredDependency> storedDependencies;
    std::set<std::string> derivations;
};

class DependencyFingerprinter
{
    ref<Store> store;
    std::unordered_map<std::string, std::string> memo;
    std::unordered_map<std::string, std::optional<std::string>> structuralMemo;
    using RecursiveManifest = std::map<std::filesystem::path, std::string>;
    std::map<std::filesystem::path, RecursiveManifest> recursiveManifests;
    std::map<std::filesystem::path, std::set<std::filesystem::path>> recursiveChanges;
    std::set<std::filesystem::path> hintedChanges;

    static bool shouldHashContents(const std::filesystem::path & path)
    {
        static const std::set<std::string> extensions{
            ".json",
            ".lock",
            ".nix",
            ".toml",
            ".yaml",
            ".yml",
        };
        return extensions.contains(path.extension().string());
    }

    static bool
    appendPathMetadata(std::string & data, const std::filesystem::path & root, const std::filesystem::path & path)
    {
        std::error_code ec;
        auto relative = path.lexically_relative(root);

        data.append(relative.generic_string());
        data.push_back('\0');
        auto status = maybeLstat(path);
        if (!status) {
            data.append("missing\0", 8);
            return false;
        }

        data.append(std::to_string(status->st_mode & S_IFMT));
        data.push_back('\0');

        if (S_ISREG(status->st_mode)) {
            data.append(std::to_string(status->st_size));
            data.push_back('\0');
        } else if (S_ISLNK(status->st_mode)) {
            auto target = std::filesystem::read_symlink(path, ec);
            data.append(ec ? "?" : target.generic_string());
            data.push_back('\0');
        }

#ifdef _WIN32
        data.append(std::to_string(status->st_mtime));
#elif defined(__APPLE__)
        data.append(std::to_string(status->st_mtimespec.tv_sec));
        data.push_back(':');
        data.append(std::to_string(status->st_mtimespec.tv_nsec));
#else
        data.append(std::to_string(status->st_mtim.tv_sec));
        data.push_back(':');
        data.append(std::to_string(status->st_mtim.tv_nsec));
#endif
        data.push_back('\0');
        return S_ISREG(status->st_mode);
    }

    static bool isAtOrUnder(const std::filesystem::path & path, const std::filesystem::path & root)
    {
        auto relative = path.lexically_normal().lexically_relative(root.lexically_normal());
        return relative.empty() || *relative.begin() != "..";
    }

    static std::string
    recursiveEntryFingerprint(const std::filesystem::path & root, const std::filesystem::path & entry)
    {
        std::string result;
        bool regular = appendPathMetadata(result, root, entry);
        if (shouldHashContents(entry) && regular) {
            result.append(hashFile(HashAlgorithm::SHA256, entry).to_string(HashFormat::Base16, false));
            result.push_back('\0');
        }
        return result;
    }

    std::string fingerprintFile(const std::filesystem::path & path)
    {
        std::error_code ec;
        auto status = std::filesystem::symlink_status(path, ec);
        if (ec)
            return "error:" + ec.message();
        if (!std::filesystem::exists(status))
            return "missing";
        if (std::filesystem::is_regular_file(status))
            return "file:" + hashFile(HashAlgorithm::SHA256, path).to_string(HashFormat::Base16, false);
        if (std::filesystem::is_symlink(status))
            return "symlink:" + std::filesystem::read_symlink(path, ec).generic_string();

        std::string data;
        appendPathMetadata(data, path.parent_path(), path);
        return "node:" + hashString(HashAlgorithm::SHA256, data).to_string(HashFormat::Base16, false);
    }

    std::string fingerprintDirectory(const std::filesystem::path & path)
    {
        std::error_code ec;
        std::vector<std::filesystem::path> entries;
        for (std::filesystem::directory_iterator
                 i(path, std::filesystem::directory_options::skip_permission_denied, ec),
             end;
             i != end;
             i.increment(ec)) {
            if (ec)
                break;
            entries.push_back(i->path());
        }
        if (ec)
            return "error:" + ec.message();

        std::ranges::sort(entries);
        std::string data;
        for (auto & entry : entries)
            appendPathMetadata(data, path, entry);
        return "directory:" + hashString(HashAlgorithm::SHA256, data).to_string(HashFormat::Base16, false);
    }

    std::string fingerprintRecursive(const std::filesystem::path & path)
    {
        std::error_code ec;
        auto status = std::filesystem::symlink_status(path, ec);
        if (ec)
            return "error:" + ec.message();
        if (!std::filesystem::exists(status))
            return "missing";
        if (!std::filesystem::is_directory(status))
            return "recursive-" + fingerprintFile(path);

        if (auto previous = recursiveManifests.find(path);
            previous != recursiveManifests.end() && !hintedChanges.empty()) {
            auto manifest = previous->second;
            std::set<std::filesystem::path> changes;
            for (auto & hinted : hintedChanges) {
                auto changed = hinted.lexically_normal();
                if (!isAtOrUnder(changed, path))
                    continue;
                changes.insert(changed);

                auto status = std::filesystem::symlink_status(changed, ec);
                if (ec || !std::filesystem::exists(status)) {
                    std::erase_if(manifest, [&](auto & item) { return isAtOrUnder(item.first, changed); });
                    ec.clear();
                    continue;
                }

                manifest.insert_or_assign(changed, recursiveEntryFingerprint(path, changed));
                if (std::filesystem::is_directory(status)) {
                    std::erase_if(manifest, [&](auto & item) {
                        return item.first != changed && isAtOrUnder(item.first, changed);
                    });
                    for (std::filesystem::recursive_directory_iterator
                             i(changed, std::filesystem::directory_options::skip_permission_denied, ec),
                         end;
                         i != end;
                         i.increment(ec)) {
                        if (ec)
                            break;
                        auto relative = i->path().lexically_relative(path);
                        if (!relative.empty() && *relative.begin() == ".git") {
                            if (i->is_directory(ec))
                                i.disable_recursion_pending();
                            continue;
                        }
                        manifest.insert_or_assign(i->path(), recursiveEntryFingerprint(path, i->path()));
                    }
                }
            }

            if (!changes.empty()) {
                std::string data;
                for (auto & [_, fingerprint] : manifest)
                    data.append(fingerprint);
                recursiveManifests.insert_or_assign(path, std::move(manifest));
                recursiveChanges.insert_or_assign(path, std::move(changes));
                return "recursive:" + hashString(HashAlgorithm::SHA256, data).to_string(HashFormat::Base16, false);
            }
        }

        std::vector<std::filesystem::path> entries{path};
        for (std::filesystem::recursive_directory_iterator
                 i(path, std::filesystem::directory_options::skip_permission_denied, ec),
             end;
             i != end;
             i.increment(ec)) {
            if (ec)
                break;
            auto relative = i->path().lexically_relative(path);
            if (!relative.empty() && *relative.begin() == ".git") {
                if (i->is_directory(ec))
                    i.disable_recursion_pending();
                continue;
            }
            entries.push_back(i->path());
        }
        if (ec)
            return "error:" + ec.message();

        std::ranges::sort(entries);
        std::string data;
        RecursiveManifest manifest;
        for (auto & entry : entries) {
            auto entryData = recursiveEntryFingerprint(path, entry);
            data.append(entryData);
            manifest.emplace(entry, std::move(entryData));
        }

        std::set<std::filesystem::path> changes;
        if (auto previous = recursiveManifests.find(path); previous != recursiveManifests.end()) {
            for (auto & [entry, fingerprint] : manifest) {
                auto old = previous->second.find(entry);
                if (old == previous->second.end() || old->second != fingerprint)
                    changes.insert(entry);
            }
            for (auto & [entry, _] : previous->second)
                if (!manifest.contains(entry))
                    changes.insert(entry);
        }
        recursiveManifests.insert_or_assign(path, std::move(manifest));
        recursiveChanges.insert_or_assign(path, std::move(changes));

        return "recursive:" + hashString(HashAlgorithm::SHA256, data).to_string(HashFormat::Base16, false);
    }

public:
    explicit DependencyFingerprinter(ref<Store> store)
        : store(std::move(store))
    {
    }

    void clear(const std::set<std::filesystem::path> & changedPaths)
    {
        memo.clear();
        structuralMemo.clear();
        recursiveChanges.clear();
        hintedChanges = changedPaths;
    }

    const std::set<std::filesystem::path> & changedPaths(const EvalDependency & dependency) const
    {
        static const std::set<std::filesystem::path> none;
        if (dependency.kind != EvalDependencyKind::Recursive)
            return none;
        auto changes = recursiveChanges.find(dependency.path);
        return changes == recursiveChanges.end() ? none : changes->second;
    }

    std::string fingerprint(const EvalDependency & dependency)
    {
        auto key = fmt("%d:%s", static_cast<int>(dependency.kind), dependency.path.string());
        if (auto i = memo.find(key); i != memo.end())
            return i->second;

        std::string result;
        auto path = dependency.path.string();
        if (path == store->storeDir || path.starts_with(store->storeDir + "/"))
            result = "store:" + path;
        else {
            switch (dependency.kind) {
            case EvalDependencyKind::File:
            case EvalDependencyKind::Import:
                result = fingerprintFile(dependency.path);
                break;
            case EvalDependencyKind::Directory:
                result = fingerprintDirectory(dependency.path);
                break;
            case EvalDependencyKind::Recursive:
                result = fingerprintRecursive(dependency.path);
                break;
            }
        }

        memo.emplace(std::move(key), result);
        return result;
    }

    std::optional<std::string> structuralFingerprint(const EvalDependency & dependency)
    {
        auto key = fmt("%d:%s", static_cast<int>(dependency.kind), dependency.path.string());
        if (auto cached = structuralMemo.find(key); cached != structuralMemo.end())
            return cached->second;

        std::optional<std::string> result;
        if ((dependency.kind != EvalDependencyKind::File && dependency.kind != EvalDependencyKind::Import)
            || dependency.path.extension() != ".nix")
            return structuralMemo.emplace(std::move(key), std::nullopt).first->second;

        std::error_code ec;
        if (!std::filesystem::is_regular_file(dependency.path, ec) || ec)
            return structuralMemo.emplace(std::move(key), std::nullopt).first->second;
        auto source = readFile(dependency.path);
        size_t offset = 0;
        while (offset < source.size()) {
            while (offset < source.size() && std::isspace(static_cast<unsigned char>(source[offset])))
                offset++;
            if (offset < source.size() && source[offset] == '#') {
                offset = source.find('\n', offset);
                if (offset == std::string::npos)
                    offset = source.size();
                continue;
            }
            if (offset + 1 < source.size() && source[offset] == '/' && source[offset + 1] == '*') {
                auto end = source.find("*/", offset + 2);
                if (end == std::string::npos) {
                    result = hashString(HashAlgorithm::SHA256, source).to_string(HashFormat::Base16, false);
                    return structuralMemo.emplace(std::move(key), std::move(result)).first->second;
                }
                offset = end + 2;
                continue;
            }
            break;
        }
        result = hashString(HashAlgorithm::SHA256, std::string_view(source).substr(offset))
                     .to_string(HashFormat::Base16, false);
        return structuralMemo.emplace(std::move(key), std::move(result)).first->second;
    }
};

class JobsetEvalCache
{
    ref<Store> store;
    DependencyFingerprinter fingerprinter;
    SQLite db;
    SQLiteStmt getNode;
    SQLiteStmt putNode;
    SQLiteStmt getDerivationAliases;
    std::unique_ptr<SQLiteTxn> transaction;
    std::map<std::string, CachedNode> staleNodes;
    std::set<std::string> invalidatedPaths;

    static constexpr std::string_view schema = R"sql(
create table if not exists Nodes (
    path          text primary key,
    value         text not null,
    dependencies  text not null,
    derivations   text not null
);
)sql";

    static EvalDependencyKind parseDependencyKind(int kind)
    {
        switch (kind) {
        case 0:
            return EvalDependencyKind::File;
        case 1:
            return EvalDependencyKind::Directory;
        case 2:
            return EvalDependencyKind::Recursive;
        case 3:
            return EvalDependencyKind::Import;
        default:
            throw Error("invalid dependency kind in jobset evaluation cache");
        }
    }

public:
    uint64_t hits = 0;
    uint64_t misses = 0;
    uint64_t writes = 0;
    bool structuralChange = false;
    std::set<std::filesystem::path> changedPaths;

    JobsetEvalCache(ref<Store> store, const std::string & key)
        : store(std::move(store))
        , fingerprinter(this->store)
    {
        auto cacheDir = getCacheDir() / "jobset-eval-v3";
        createDirs(cacheDir);
        auto cacheName = hashString(HashAlgorithm::SHA256, key).to_string(HashFormat::Base16, false) + ".sqlite";
        db = SQLite(cacheDir / cacheName, {.useWAL = settings.useSQLiteWAL});
        db.isCache();
        db.exec(std::string(schema));
        getNode.create(db, "select value, dependencies, derivations from Nodes where path = ?");
        putNode.create(db, "insert or replace into Nodes(path, value, dependencies, derivations) values (?, ?, ?, ?)");
        getDerivationAliases.create(
            db,
            "select path from Nodes where exists "
            "(select 1 from json_each(Nodes.derivations) where json_each.value = ?)");
        transaction = std::make_unique<SQLiteTxn>(db);
    }

    ~JobsetEvalCache()
    {
        if (transaction && transaction->active)
            transaction->commit();
    }

    void commitGeneration()
    {
        if (transaction && transaction->active)
            transaction->commit();
        transaction = std::make_unique<SQLiteTxn>(db);
    }

    void beginGeneration(const std::set<std::filesystem::path> & changeHints = {})
    {
        fingerprinter.clear(changeHints);
        hits = 0;
        misses = 0;
        writes = 0;
        structuralChange = false;
        changedPaths = changeHints;
        staleNodes.clear();
        invalidatedPaths.clear();
    }

    std::optional<CachedNode> get(const std::string & path)
    {
        if (staleNodes.contains(path))
            return std::nullopt;
        bool forcedStale = invalidatedPaths.erase(path) != 0;

        auto query = getNode.use().apply(path);
        if (!query.next()) {
            misses++;
            return std::nullopt;
        }

        CachedNode node;
        node.value = nlohmann::json::parse(query.getStr(0));
        auto dependencies = nlohmann::json::parse(query.getStr(1));
        for (auto & item : dependencies) {
            StoredDependency stored{
                .dependency =
                    EvalDependency{
                        .kind = parseDependencyKind(item.at("kind").get<int>()),
                        .path = item.at("path").get<std::string>(),
                    },
                .fingerprint = item.at("fingerprint").get<std::string>(),
                .structuralFingerprint = item.contains("structuralFingerprint")
                                             ? std::make_optional(item.at("structuralFingerprint").get<std::string>())
                                             : std::nullopt,
                .own = item.value("own", false),
            };
            node.dependencies.paths.insert(stored.dependency);
            if (stored.own)
                node.ownDependencies.paths.insert(stored.dependency);
            node.storedDependencies.push_back(std::move(stored));
        }
        for (auto & derivation : nlohmann::json::parse(query.getStr(2)))
            node.derivations.insert(derivation.get<std::string>());

        if (forcedStale) {
            staleNodes.insert_or_assign(path, node);
            misses++;
            return std::nullopt;
        }

        bool dependenciesValid = true;
        for (auto & dependency : node.storedDependencies) {
            if (fingerprinter.fingerprint(dependency.dependency) != dependency.fingerprint) {
                bool structurallyChanged = dependency.dependency.kind != EvalDependencyKind::Recursive;
                if (dependency.structuralFingerprint) {
                    structurallyChanged =
                        fingerprinter.structuralFingerprint(dependency.dependency) != dependency.structuralFingerprint;
                }
                structuralChange = structuralChange || structurallyChanged;
                auto & changes = fingerprinter.changedPaths(dependency.dependency);
                if (changes.empty())
                    changedPaths.insert(dependency.dependency.path);
                else
                    changedPaths.insert(changes.begin(), changes.end());
                dependenciesValid = false;
            }
        }

        if (!dependenciesValid) {
            staleNodes.insert_or_assign(path, node);
            misses++;
            return std::nullopt;
        }

        for (auto & derivation : node.derivations) {
            try {
                auto path = store->parseStorePath(derivation);
                path.requireDerivation();
                if (store->isValidPath(path))
                    continue;
            } catch (Error &) {
            }
            {
                staleNodes.insert_or_assign(path, node);
                misses++;
                return std::nullopt;
            }
        }

        hits++;
        return node;
    }

    const CachedNode * stale(const std::string & path) const
    {
        auto node = staleNodes.find(path);
        return node == staleNodes.end() ? nullptr : &node->second;
    }

    void forceStale(const std::string & path, CachedNode node)
    {
        staleNodes.insert_or_assign(path, std::move(node));
        assert(hits > 0);
        hits--;
        misses++;
    }

    void invalidateDerivationAliases(const std::string & path, const std::string & except)
    {
        auto query = getDerivationAliases.use().apply(path);
        while (query.next()) {
            auto alias = query.getStr(0);
            if (alias != except)
                invalidatedPaths.insert(alias);
        }
    }

    void
    put(const std::string & path,
        const nlohmann::json & value,
        const EvalDependencies & dependenciesToStore,
        const EvalDependencies & ownDependencies,
        const std::set<std::string> & derivationsToStore)
    {
        if (!dependenciesToStore.complete)
            return;

        nlohmann::json dependencies = nlohmann::json::array();
        for (auto & dependency : dependenciesToStore.paths) {
            auto dependencyPath = dependency.path.string();
            if (dependencyPath == store->storeDir || dependencyPath.starts_with(store->storeDir + "/"))
                continue;
            nlohmann::json storedDependency{
                {"kind", static_cast<int>(dependency.kind)},
                {"path", std::move(dependencyPath)},
                {"fingerprint", fingerprinter.fingerprint(dependency)},
            };
            if (auto structuralFingerprint = fingerprinter.structuralFingerprint(dependency))
                storedDependency["structuralFingerprint"] = std::move(*structuralFingerprint);
            if (ownDependencies.paths.contains(dependency))
                storedDependency["own"] = true;
            dependencies.push_back(std::move(storedDependency));
        }

        nlohmann::json derivations = nlohmann::json::array();
        for (auto & derivation : derivationsToStore)
            derivations.push_back(derivation);

        putNode.use().apply(path).apply(value.dump()).apply(dependencies.dump()).apply(derivations.dump()).exec();
        writes++;
    }

    void put(const std::string & path, const CachedNode & node)
    {
        put(path, node.value, node.dependencies, node.ownDependencies, node.derivations);
    }
};

class DerivationTemplateRewriter
{
    ref<Store> store;
    std::map<StorePath, StorePath> derivationRewrites;
    std::map<StorePath, StorePath> sourceRewrites;
    StringMap stringRewrites;
    std::set<StorePath> unchangedDerivations;
    std::set<StorePath> rewritingDerivations;
    bool allowed;
    bool enabled = false;
    bool validated = false;

    bool addStringRewrite(const StorePath & from, const StorePath & to)
    {
        auto fromString = store->printStorePath(from);
        auto toString = store->printStorePath(to);
        auto [entry, inserted] = stringRewrites.emplace(std::move(fromString), std::move(toString));
        return inserted || entry->second == store->printStorePath(to);
    }

    Derivation readDerivation(const StorePath & path, std::string_view operation)
    {
        try {
            return store->readDerivation(path);
        } catch (Error & e) {
            e.addTrace({}, "while %s derivation '%s'", operation, store->printStorePath(path));
            throw;
        }
    }

    bool addDerivationRewrite(const StorePath & from, const StorePath & to)
    {
        auto [entry, inserted] = derivationRewrites.emplace(from, to);
        if (!inserted && entry->second != to)
            return false;
        if (!addStringRewrite(from, to))
            return false;

        auto oldDerivation = readDerivation(from, "reading original");
        auto newDerivation = readDerivation(to, "reading replacement");
        if (oldDerivation.outputNames() != newDerivation.outputNames())
            return false;
        for (auto & outputName : oldDerivation.outputNames()) {
            auto oldOutput = oldDerivation.outputs.at(outputName).path(*store, oldDerivation.name, outputName);
            auto newOutput = newDerivation.outputs.at(outputName).path(*store, newDerivation.name, outputName);
            if (oldOutput.has_value() != newOutput.has_value())
                return false;
            if (oldOutput && !addStringRewrite(*oldOutput, *newOutput))
                return false;
        }
        return true;
    }

    std::optional<StorePath> rewriteOne(const StorePath & oldPath, bool remember)
    {
        if (auto known = derivationRewrites.find(oldPath); known != derivationRewrites.end())
            return known->second;
        if (unchangedDerivations.contains(oldPath))
            return std::nullopt;
        if (!rewritingDerivations.insert(oldPath).second)
            return std::nullopt;
        Finally stopRewriting{[&]() { rewritingDerivations.erase(oldPath); }};

        auto derivation = readDerivation(oldPath, "rewriting");
        bool changed = false;

        for (auto input = derivation.inputs.drvs.map.begin(); input != derivation.inputs.drvs.map.end();) {
            auto replacement = derivationRewrites.find(input->first);
            std::optional<StorePath> rewrittenInput;
            if (replacement != derivationRewrites.end())
                rewrittenInput = replacement->second;
            else
                rewrittenInput = rewriteOne(input->first, true);
            if (!rewrittenInput) {
                ++input;
                continue;
            }
            auto node = std::move(input->second);
            input = derivation.inputs.drvs.map.erase(input);
            derivation.inputs.drvs.map.emplace(*rewrittenInput, std::move(node));
            changed = true;
        }

        StorePathSet rewrittenSources;
        for (auto & source : derivation.inputs.srcs) {
            if (auto replacement = sourceRewrites.find(source); replacement != sourceRewrites.end()) {
                rewrittenSources.insert(replacement->second);
                changed = true;
            } else
                rewrittenSources.insert(source);
        }
        derivation.inputs.srcs = std::move(rewrittenSources);

        if (!changed) {
            unchangedDerivations.insert(oldPath);
            return std::nullopt;
        }

        derivation.applyRewrites(stringRewrites);
        for (auto & [name, output] : derivation.outputs) {
            if (std::holds_alternative<DerivationOutput::InputAddressed>(output.raw)) {
                output = DerivationOutput::Deferred{};
                derivation.env[name] = "";
            }
        }
        derivation.fillInOutputPaths(*store);
        auto newPath = store->writeDerivation(derivation, NoRepair);
        if (remember && !addDerivationRewrite(oldPath, newPath))
            return std::nullopt;
        return newPath;
    }

    static void rewriteJson(nlohmann::json & value, const std::map<std::string, std::string> & rewrites)
    {
        if (value.is_string()) {
            auto string = value.get<std::string>();
            if (auto replacement = rewrites.find(string); replacement != rewrites.end())
                value = replacement->second;
        } else if (value.is_array()) {
            for (auto & item : value)
                rewriteJson(item, rewrites);
        } else if (value.is_object()) {
            for (auto & [_, item] : value.items())
                rewriteJson(item, rewrites);
        }
    }

public:
    uint64_t hits = 0;

    DerivationTemplateRewriter(ref<Store> store, bool allowed)
        : store(std::move(store))
        , allowed(allowed)
    {
    }

    bool canRewrite(size_t derivationCount) const
    {
        return enabled && (validated || derivationCount == 1);
    }

    void seedSourceRewrites(const std::map<std::string, std::string> & rewrites)
    {
        if (!allowed)
            return;
        for (auto & [oldPathString, newPathString] : rewrites) {
            auto oldPath = store->parseStorePath(oldPathString);
            auto newPath = store->parseStorePath(newPathString);
            auto [entry, inserted] = sourceRewrites.emplace(oldPath, newPath);
            if ((!inserted && entry->second != newPath) || !addStringRewrite(oldPath, newPath))
                throw Error("conflicting incremental source path rewrite for '%s'", oldPathString);
            unchangedDerivations.clear();
            enabled = true;
        }
    }

    bool initialize(const std::string & oldPathString, const std::string & newPathString)
    {
        if (!allowed || enabled || oldPathString == newPathString)
            return enabled;

        auto oldPath = store->parseStorePath(oldPathString);
        auto newPath = store->parseStorePath(newPathString);
        auto oldDerivation = readDerivation(oldPath, "initializing from");
        auto newDerivation = readDerivation(newPath, "initializing with");

        std::vector<StorePath> removedDerivations;
        std::vector<StorePath> addedDerivations;
        for (auto & [path, _] : oldDerivation.inputs.drvs.map)
            if (!newDerivation.inputs.drvs.map.contains(path))
                removedDerivations.push_back(path);
        for (auto & [path, _] : newDerivation.inputs.drvs.map)
            if (!oldDerivation.inputs.drvs.map.contains(path))
                addedDerivations.push_back(path);

        std::vector<StorePath> removedSources;
        std::vector<StorePath> addedSources;
        std::ranges::set_difference(
            oldDerivation.inputs.srcs, newDerivation.inputs.srcs, std::back_inserter(removedSources));
        std::ranges::set_difference(
            newDerivation.inputs.srcs, oldDerivation.inputs.srcs, std::back_inserter(addedSources));

        if (removedDerivations.size() != addedDerivations.size() || removedSources.size() != addedSources.size()
            || removedDerivations.size() + removedSources.size() != 1)
            return false;

        if (!removedDerivations.empty()) {
            if (!addDerivationRewrite(removedDerivations.front(), addedDerivations.front()))
                return false;
        } else {
            sourceRewrites.emplace(removedSources.front(), addedSources.front());
            if (!addStringRewrite(removedSources.front(), addedSources.front()))
                return false;
        }

        auto candidate = rewriteOne(oldPath, false);
        if (!candidate || *candidate != newPath || readDerivation(*candidate, "validating rewritten") != newDerivation)
            return false;
        if (!addDerivationRewrite(oldPath, newPath))
            return false;

        unchangedDerivations.clear();
        enabled = true;
        validated = true;
        return true;
    }

    std::optional<CachedNode> rewrite(const CachedNode & stale)
    {
        if (!enabled || stale.derivations.empty())
            return std::nullopt;

        CachedNode rewritten = stale;
        rewritten.derivations.clear();
        std::map<std::string, std::string> jsonRewrites;
        for (auto & oldPathString : stale.derivations) {
            auto oldPath = store->parseStorePath(oldPathString);
            auto newPath = rewriteOne(oldPath, true);
            if (!newPath)
                return std::nullopt;
            auto newPathString = store->printStorePath(*newPath);
            rewritten.derivations.insert(newPathString);
            jsonRewrites.emplace(oldPathString, std::move(newPathString));
        }
        rewriteJson(rewritten.value, jsonRewrites);
        hits++;
        validated = true;
        return rewritten;
    }
};

struct TraversalResult
{
    nlohmann::json value;
    EvalDependencies dependencies;
    std::set<std::string> derivations;
};

struct LiveNode
{
    Value * value = nullptr;
    RootValue original;
    EvalDependencies ownDependencies;
    bool prepared = false;
};

using LiveNodes = std::map<std::string, LiveNode>;

class JobsetTraverser
{
    EvalState & state;
    JobsetEvalCache & cache;
    DerivationTemplateRewriter & derivationRewriter;
    LiveNodes & liveNodes;
    bool retainLiveNodes;
    size_t liveNodeLimit;
    bool & liveNodeLimitReached;
    bool validateReadyValues;

    static uint64_t
    elapsedNanoseconds(std::chrono::steady_clock::time_point start, std::chrono::steady_clock::time_point end)
    {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();
    }

    static bool
    dependencyAffected(const EvalDependency & dependency, const std::set<std::filesystem::path> & changedPaths)
    {
        auto dependencyPath = dependency.path.lexically_normal();
        for (auto & changed : changedPaths) {
            auto changedPath = changed.lexically_normal();
            if (dependency.kind != EvalDependencyKind::Recursive) {
                if (changedPath == dependencyPath)
                    return true;
                continue;
            }
            auto relative = changedPath.lexically_relative(dependencyPath);
            if (relative.empty() || *relative.begin() != "..")
                return true;
        }
        return false;
    }

    static std::string cachePath(const std::vector<std::string> & path)
    {
        return nlohmann::json(path).dump();
    }

    bool semanticallyAffected(const EvalDependencies & dependencies) const
    {
        return std::ranges::any_of(dependencies.paths, [&](auto & dependency) {
            return dependency.kind != EvalDependencyKind::Recursive
                   && dependencyAffected(dependency, cache.changedPaths);
        });
    }

    TraversalResult traverse(
        Value & value,
        PosIdx pos,
        std::vector<std::string> & path,
        EvalDependencies initial = {},
        bool invalidateSubtree = false)
    {
        auto key = cachePath(path);
        auto cacheLookupStart = std::chrono::steady_clock::now();
        auto cached = cache.get(key);
        if (cached && invalidateSubtree) {
            cache.forceStale(key, std::move(*cached));
            cached.reset();
        }
        if (cached && validateReadyValues && cached->value.is_object() && value.type() == nAttrs) {
            cache.forceStale(key, std::move(*cached));
            cached.reset();
        }
        if (cached && validateReadyValues && cached->value.is_string() && value.type() == nAttrs) {
            if (auto drvPath = value.attrs()->get(state.s.drvPath); drvPath && drvPath->value->type() == nString) {
                auto currentPath = std::string(drvPath->value->string_view());
                if (currentPath != cached->value.get<std::string>()) {
                    cache.forceStale(key, std::move(*cached));
                    cached.reset();
                }
            }
        }
        cacheLookupNanoseconds += elapsedNanoseconds(cacheLookupStart, std::chrono::steady_clock::now());
        if (cached) {
            if (derivationRewriter.canRewrite(cached->derivations.size())) {
                if (auto rewritten = derivationRewriter.rewrite(*cached)) {
                    cache.put(key, *rewritten);
                    return TraversalResult{
                        .value = std::move(rewritten->value),
                        .dependencies = std::move(rewritten->dependencies),
                        .derivations = std::move(rewritten->derivations),
                    };
                }
            }
            return TraversalResult{
                .value = std::move(cached->value),
                .dependencies = std::move(cached->dependencies),
                .derivations = std::move(cached->derivations),
            };
        }

        auto stale = cache.stale(key);
        bool invalidateChildren = invalidateSubtree;
        if (stale && !invalidateChildren)
            invalidateChildren = std::ranges::any_of(stale->ownDependencies.paths, [&](auto & dependency) {
                return dependencyAffected(dependency, cache.changedPaths);
            });
        derivationRewriter.seedSourceRewrites(state.getIncrementalStorePathRewrites());
        if (stale && !semanticallyAffected(stale->dependencies)
            && derivationRewriter.canRewrite(stale->derivations.size())) {
            if (auto rewritten = derivationRewriter.rewrite(*stale)) {
                cache.put(key, *rewritten);
                return TraversalResult{
                    .value = std::move(rewritten->value),
                    .dependencies = std::move(rewritten->dependencies),
                    .derivations = std::move(rewritten->derivations),
                };
            }
        }

        RootValue original;
        if (retainLiveNodes) {
            if (auto live = liveNodes.find(key); live != liveNodes.end() && live->second.value == &value) {
                original = live->second.original;
                bool prepared = std::exchange(live->second.prepared, false);
                bool affected = std::ranges::any_of(live->second.ownDependencies.paths, [&](auto & dependency) {
                    return dependencyAffected(dependency, cache.changedPaths);
                });
                if (affected && original && !prepared)
                    value = **original;
            }
            if (!original && (value.isThunk() || value.isApp())) {
                if (!liveNodes.contains(key) && liveNodes.size() >= liveNodeLimit)
                    liveNodeLimitReached = true;
                else {
                    auto snapshot = state.allocValue();
                    *snapshot = value;
                    original = allocRootValue(snapshot);
                }
            }
        }

        EvalDependencies own;
        own.merge(initial);
        auto previous = state.beginCollectingEvalDependencies(own);
        bool collectorActive = true;
        Finally restoreCollector{[&]() {
            if (collectorActive)
                state.endCollectingEvalDependencies(previous);
        }};

        auto forceStart = std::chrono::steady_clock::now();
        state.recordEvalDependency(pos);
        state.forceValue(value, pos);

        bool derivation = state.isDerivation(value);
        std::vector<const Attr *> attributes;
        std::string drvPath;

        if (derivation) {
            auto attr = value.attrs()->get(state.s.drvPath);
            if (!attr)
                state.error<EvalError>("derivation is missing its 'drvPath' attribute").atPos(pos).debugThrow();
            NixStringContext context;
            auto storePath = state.coerceToStorePath(
                attr->pos, *attr->value, context, "while evaluating a cached job derivation path");
            storePath.requireDerivation();
            drvPath = state.store->printStorePath(storePath);
        } else if (value.type() == nString) {
            drvPath = value.string_view();
            derivation = state.store->isStorePath(drvPath) && hasSuffix(drvPath, drvExtension);
        } else if (value.type() == nAttrs) {
            attributes.reserve(value.attrs()->size());
            for (auto & attr : *value.attrs())
                attributes.push_back(&attr);
            std::ranges::sort(attributes, [&](auto left, auto right) {
                if (stale && stale->value.is_object()) {
                    auto leftValue = stale->value.find(std::string(state.symbols[left->name]));
                    auto rightValue = stale->value.find(std::string(state.symbols[right->name]));
                    bool leftLeaf = leftValue != stale->value.end() && !leftValue->is_object();
                    bool rightLeaf = rightValue != stale->value.end() && !rightValue->is_object();
                    if (leftLeaf != rightLeaf)
                        return !leftLeaf;
                }
                return std::string_view(state.symbols[left->name]) < std::string_view(state.symbols[right->name]);
            });
        }

        state.endCollectingEvalDependencies(previous);
        collectorActive = false;
        forceNanoseconds += elapsedNanoseconds(forceStart, std::chrono::steady_clock::now());
        own.transientPositions.clear();
        auto ownDependencies = own;
        if (retainLiveNodes)
            liveNodes.insert_or_assign(
                key,
                LiveNode{
                    .value = &value,
                    .original = std::move(original),
                    .ownDependencies = ownDependencies,
                });
        TraversalResult result;
        result.dependencies = std::move(own);

        if (derivation) {
            result.value = drvPath;
            result.derivations.insert(std::move(drvPath));
            derivationRewriter.seedSourceRewrites(state.getIncrementalStorePathRewrites());
            if (stale && stale->derivations.size() == 1) {
                auto & oldPath = *stale->derivations.begin();
                auto & newPath = result.value.get_ref<const std::string &>();
                if (oldPath != newPath)
                    cache.invalidateDerivationAliases(oldPath, key);
                derivationRewriter.initialize(oldPath, newPath);
            }
        } else if (value.type() == nAttrs) {
            result.value = nlohmann::json::object();
            for (auto attr : attributes) {
                auto name = std::string(state.symbols[attr->name]);
                path.push_back(name);
                auto child = traverse(*attr->value, attr->pos, path, {}, invalidateChildren);
                path.pop_back();
                result.value[name] = std::move(child.value);
                result.dependencies.merge(child.dependencies);
                result.derivations.insert(child.derivations.begin(), child.derivations.end());
            }
        } else
            result.value = nullptr;

        auto cacheWriteStart = std::chrono::steady_clock::now();
        cache.put(key, result.value, result.dependencies, ownDependencies, result.derivations);
        cacheWriteNanoseconds += elapsedNanoseconds(cacheWriteStart, std::chrono::steady_clock::now());
        return result;
    }

public:
    uint64_t cacheLookupNanoseconds = 0;
    uint64_t forceNanoseconds = 0;
    uint64_t cacheWriteNanoseconds = 0;

    JobsetTraverser(
        EvalState & state,
        JobsetEvalCache & cache,
        DerivationTemplateRewriter & derivationRewriter,
        LiveNodes & liveNodes,
        bool retainLiveNodes,
        size_t liveNodeLimit,
        bool & liveNodeLimitReached,
        bool validateReadyValues)
        : state(state)
        , cache(cache)
        , derivationRewriter(derivationRewriter)
        , liveNodes(liveNodes)
        , retainLiveNodes(retainLiveNodes)
        , liveNodeLimit(liveNodeLimit)
        , liveNodeLimitReached(liveNodeLimitReached)
        , validateReadyValues(validateReadyValues)
    {
    }

    size_t prepareInvalidatedLiveNodes()
    {
        size_t prepared = 0;
        if (!retainLiveNodes)
            return prepared;
        for (auto & [_, live] : liveNodes) {
            if (!live.value || !live.original)
                continue;
            bool affected = std::ranges::any_of(live.ownDependencies.paths, [&](auto & dependency) {
                return dependencyAffected(dependency, cache.changedPaths);
            });
            if (!affected)
                continue;
            *live.value = **live.original;
            live.prepared = true;
            prepared++;
        }
        return prepared;
    }

    TraversalResult traverse(Value & value, PosIdx pos, EvalDependencies initial)
    {
        std::vector<std::string> path;
        return traverse(value, pos, path, std::move(initial));
    }
};

} // namespace

struct CmdEvalJobs : EvalCommand, MixReadOnlyOption, MixPrintJSON
{
    std::string cacheKey;
    bool cacheStats = false;
    bool serve = false;
    bool retainEvaluatorValues = false;
    size_t retainedValueLimit = 100000;
    size_t retainedMemoryLimitMiB = 8192;
    std::optional<std::string> expression;
    std::optional<std::filesystem::path> file;
    std::optional<std::filesystem::path> watchPath;

    CmdEvalJobs()
    {
        addFlag({
            .longName = "cache-key",
            .description = "Stable identity of the jobset evaluation cache.",
            .labels = {"name"},
            .handler = {&cacheKey},
        });
        addFlag({
            .longName = "cache-stats",
            .description = "Print incremental evaluation cache statistics.",
            .handler = {&cacheStats, true},
        });
        addFlag({
            .longName = "expr",
            .description = "Evaluate the job tree expression *expr*.",
            .labels = {"expr"},
            .handler = {&expression},
        });
        addFlag({
            .longName = "file",
            .shortName = 'f',
            .description = "Evaluate the job tree expression in *file*.",
            .labels = {"file"},
            .handler = {&file},
        });
        addFlag({
            .longName = "serve",
            .description = "Keep the evaluator alive and reevaluate after each input line.",
            .handler = {&serve, true},
        });
        addFlag({
            .longName = "retain-evaluator-values",
            .description =
                "Retain dependency-bearing job-tree values between served generations. This uses more memory, but "
                "allows affected jobs to be restored in place after source changes.",
            .handler = {&retainEvaluatorValues, true},
        });
        addFlag({
            .longName = "retained-value-limit",
            .description =
                "Retain at most *n* evaluator values. Exceeding the limit releases the retained evaluator and "
                "safely falls back to loading a fresh root after source changes.",
            .labels = {"n"},
            .handler = {&retainedValueLimit},
        });
        addFlag({
            .longName = "retained-memory-limit",
            .description =
                "Release the persistent evaluator once the garbage-collected heap reaches *mib* MiB. The current "
                "generation completes correctly and subsequent changes use the on-disk cache with a fresh "
                "evaluator. Set to 0 to disable this watermark.",
            .labels = {"mib"},
            .handler = {&retainedMemoryLimitMiB},
        });
        addFlag({
            .longName = "watch-path",
            .description = "Invalidate mutable imports below *path* between served evaluations.",
            .labels = {"path"},
            .handler = {&watchPath},
        });
    }

    std::string description() override
    {
        return "evaluate a derivation job tree with persistent incremental caching";
    }

    Category category() override
    {
        return catSecondary;
    }

    void run(ref<Store> store) override
    {
        if (cacheKey.empty())
            throw UsageError("'--cache-key' is required");
        if (expression.has_value() == file.has_value())
            throw UsageError("exactly one of '--expr' or '--file' is required");
        if (serve && !watchPath)
            throw UsageError("'--watch-path' is required with '--serve'");
        if (retainedMemoryLimitMiB > std::numeric_limits<size_t>::max() / (1024 * 1024))
            throw UsageError("'--retained-memory-limit' is too large");

        auto retainedMemoryLimit =
            retainedMemoryLimitMiB == 0 ? std::numeric_limits<size_t>::max() : retainedMemoryLimitMiB * 1024 * 1024;

        JobsetEvalCache cache(getEvalStore(), cacheKey);
        EvalState * persistentState = nullptr;
        RootValue persistentRoot;
        PosIdx persistentPos = noPos;
        LiveNodes liveNodes;
        bool first = true;
        bool liveNodeLimitReached = false;
        std::set<std::filesystem::path> hintedChanges;

        do {
            auto generationStart = std::chrono::steady_clock::now();
            bool hintedGeneration = !hintedChanges.empty();
            cache.beginGeneration(hintedChanges);
            hintedChanges.clear();
            uint64_t traversalLookupNanoseconds = 0;
            uint64_t traversalForceNanoseconds = 0;
            uint64_t traversalWriteNanoseconds = 0;
            uint64_t derivationTemplateHits = 0;
            uint64_t invalidationNanoseconds = 0;
            size_t invalidatedValues = 0;
            bool reloadRoot = false;

            if (!first && watchPath) {
                auto watchedRoot = std::filesystem::absolute(*watchPath).lexically_normal();
                reloadRoot = std::ranges::any_of(cache.changedPaths, [&](auto & changed) {
                    auto relative = changed.lexically_normal().lexically_relative(watchedRoot);
                    return relative.empty() || *relative.begin() != "..";
                });
            }
            reloadRoot = reloadRoot && !retainEvaluatorValues;

            nlohmann::json result;
            auto root = cache.get("[]");
            if (root && hintedGeneration) {
                cache.forceStale("[]", std::move(*root));
                root.reset();
            }
            auto rootLookupDone = std::chrono::steady_clock::now();
            if (root)
                result = std::move(root->value);
            else {
                if (!first && persistentState) {
                    auto invalidationStart = std::chrono::steady_clock::now();
                    persistentState->invalidateFileCache(cache.changedPaths);
                    invalidatedValues = persistentState->invalidateIncrementalValues(cache.changedPaths, true, false);
                    if (reloadRoot) {
                        liveNodes.clear();
                        persistentRoot.reset();
                    }
                    invalidationNanoseconds = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                                  std::chrono::steady_clock::now() - invalidationStart)
                                                  .count();
                }
                auto state = getEvalState();
                persistentState = &*state;
                if (serve)
                    state->enableIncrementalEvaluation(retainEvaluatorValues, retainedValueLimit, retainedMemoryLimit);
                auto staleRoot = cache.stale("[]");
                DerivationTemplateRewriter derivationRewriter(
                    state->store, staleRoot && !staleRoot->derivations.empty());
                JobsetTraverser traverser(
                    *state,
                    cache,
                    derivationRewriter,
                    liveNodes,
                    retainEvaluatorValues,
                    retainedValueLimit,
                    liveNodeLimitReached,
                    reloadRoot);

                auto loadRoot = [&]() {
                    if (persistentRoot) {
                        state->clearIncrementalEvaluationCaches();
                        liveNodes.clear();
                        persistentRoot.reset();
                        state->fullGC();
                    }
                    EvalDependencies initial;
                    auto previous = state->beginCollectingEvalDependencies(initial);
                    auto value = state->allocValue();
                    PosIdx pos = noPos;
                    if (expression) {
                        auto dir = absPath(getCommandBaseDir());
                        auto parsed = state->parseExprFromString(*expression, state->rootPath(dir.string()));
                        pos = parsed->getPos();
                        state->eval(parsed, *value);
                    } else {
                        auto dir = absPath(getCommandBaseDir());
                        auto path = lookupFileArg(*state, file->string(), &dir);
                        state->evalFile(path, *value);
                    }

                    auto called = state->allocValue();
                    state->autoCallFunction(*getAutoArgs(*state), *value, *called);
                    state->endCollectingEvalDependencies(previous);
                    persistentRoot = allocRootValue(called);
                    persistentPos = pos;
                    return initial;
                };

                EvalDependencies initial;
                if (!persistentRoot)
                    initial = loadRoot();
                else
                    traverser.prepareInvalidatedLiveNodes();

                auto traversed = traverser.traverse(**persistentRoot, persistentPos, std::move(initial));
                result = std::move(traversed.value);
                traversalLookupNanoseconds = traverser.cacheLookupNanoseconds;
                traversalForceNanoseconds = traverser.forceNanoseconds;
                traversalWriteNanoseconds = traverser.cacheWriteNanoseconds;
                derivationTemplateHits = derivationRewriter.hits;
            }

            auto evaluationDone = std::chrono::steady_clock::now();
            bool retainedMemoryLimitReached = false;
            cache.commitGeneration();
            logger->stop();
            if (serve)
                writeFull(getStandardOutput(), result.dump() + "\n");
            else
                printJSON(result);
            if (cacheStats)
                printError(
                    "eval-jobs cache: %d hit(s), %d miss(es), %d write(s), %d ms lookup, %d ms evaluation",
                    cache.hits,
                    cache.misses,
                    cache.writes,
                    std::chrono::duration_cast<std::chrono::milliseconds>(rootLookupDone - generationStart).count(),
                    std::chrono::duration_cast<std::chrono::milliseconds>(evaluationDone - rootLookupDone).count());
            if (cacheStats && traversalLookupNanoseconds + traversalForceNanoseconds + traversalWriteNanoseconds != 0)
                printError(
                    "eval-jobs traversal: %d ms cache lookup, %d ms forcing, %d ms cache write",
                    traversalLookupNanoseconds / 1000000,
                    traversalForceNanoseconds / 1000000,
                    traversalWriteNanoseconds / 1000000);
            if (cacheStats && derivationTemplateHits != 0)
                printError("eval-jobs derivation templates: %d hit(s)", derivationTemplateHits);
            if (cacheStats && invalidationNanoseconds != 0)
                printError(
                    "eval-jobs invalidation: %d ms, %d value(s) restored",
                    invalidationNanoseconds / 1000000,
                    invalidatedValues);
            if (serve && persistentState) {
                if (!retainEvaluatorValues) {
                    persistentRoot.reset();
                    persistentState->fullGC(true);
                }
                retainedMemoryLimitReached = retainedMemoryLimit != std::numeric_limits<size_t>::max()
                                             && persistentState->evaluatorHeapSize() >= retainedMemoryLimit;
            }
            if (cacheStats && persistentState) {
                auto [affectedPaths, changedPaths] = persistentState->getIncrementalPathRefreshCounts();
                printError(
                    "eval-jobs incremental state: %d internal value(s), %d live job(s), %d path(s), %d MiB heap, "
                    "%d affected, %d changed, %d rewritten",
                    persistentState->getIncrementalValueCount(),
                    liveNodes.size(),
                    persistentState->getIncrementalPathResultCount(),
                    persistentState->evaluatorHeapSize() / (1024 * 1024),
                    affectedPaths,
                    changedPaths,
                    persistentState->getIncrementalStorePathRewrites().size());
                if (liveNodeLimitReached) {
                    printError(
                        "eval-jobs incremental state: retained-value limit of %d reached; evaluator state will be "
                        "released",
                        retainedValueLimit);
                } else if (retainedMemoryLimitReached) {
                    printError(
                        "eval-jobs incremental state: retained-memory limit of %d MiB reached; served evaluator "
                        "will exit after this generation",
                        retainedMemoryLimitMiB);
                } else if (persistentState->incrementalValueRetentionOverflowed()) {
                    if (persistentState->incrementalRetentionMemoryExceeded())
                        printError(
                            "eval-jobs incremental state: retained-memory limit of %d MiB reached; evaluator state "
                            "will be released",
                            retainedMemoryLimitMiB);
                    else
                        printError(
                            "eval-jobs incremental state: retained-value limit of %d reached; evaluator state will "
                            "be released",
                            retainedValueLimit);
                }
            }

            if (persistentState
                && (liveNodeLimitReached || retainedMemoryLimitReached
                    || persistentState->incrementalValueRetentionOverflowed())) {
                liveNodes.clear();
                persistentRoot.reset();
                persistentState = nullptr;
                resetEvalState();
                if (!retainedMemoryLimitReached)
                    EvalState::fullGC(true);
                liveNodeLimitReached = false;
            }

            first = false;
            if (!serve || retainedMemoryLimitReached)
                break;
        } while ([&]() {
            std::string line;
            if (!std::getline(std::cin, line))
                return false;
            if (line.empty())
                return true;

            if (line.front() == '[') {
                for (auto & path : nlohmann::json::parse(line))
                    hintedChanges.insert(std::filesystem::absolute(path.get<std::string>()));
            } else
                hintedChanges.insert(std::filesystem::absolute(line));
            return true;
        }());
    }
};

static auto rCmdEvalJobs = registerCommand<CmdEvalJobs>("eval-jobs");

} // namespace nix

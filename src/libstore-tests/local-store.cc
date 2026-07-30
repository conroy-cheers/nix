#include <gtest/gtest.h>

#include "nix/store/local-store.hh"
#include "nix/store/tests/libstore.hh"
#include "nix/util/file-system.hh"
#include "nix/util/memory-source-accessor.hh"
#include "nix/util/tests/gmock-matchers.hh"

// Needed for template specialisations. This is not good! When we
// overhaul how store configs work, this should be fixed.
#include "nix/util/args.hh"
#include "nix/util/config-impl.hh"
#include "nix/util/abstract-setting-to-json.hh"

namespace nix {

namespace {

class LocalStoreDeltaTest : public LibStoreTest
{
public:
    LocalStoreDeltaTest()
        : LibStoreTest(openStore())
    {
    }
};

} // namespace

TEST_F(LocalStoreDeltaTest, addToStoreFromBaseMatchesFullIngestion)
{
    auto directory = createTempDir();
    AutoDelete cleanup(directory, true);
    createDirs(directory / "nested");
    writeFile(directory / "keep", "unchanged");
    writeFile(directory / "nested/change", "before");
    writeFile(directory / "remove", "obsolete");

    auto base = store->addToStore("delta-source", SourcePath(makeFSSourceAccessor(directory)));
    auto replacement = make_ref<MemorySourceAccessor>();
    replacement->root = MemorySourceAccessor::File{MemorySourceAccessor::File::Regular{.contents = "after"}};
    auto incremental = store->addToStoreFromBase(
        "delta-source",
        base,
        {
            {CanonPath("nested/change"), SourcePath(replacement)},
            {CanonPath("remove"), std::nullopt},
        });
    ASSERT_TRUE(incremental);

    writeFile(directory / "nested/change", "after");
    deletePath(directory / "remove");
    auto full = store->addToStore("delta-source", SourcePath(makeFSSourceAccessor(directory)));
    EXPECT_EQ(*incremental, full);

    auto accessor = store->getFSAccessor(*incremental);
    EXPECT_THAT(accessor, testing::HasContents(CanonPath("keep"), "unchanged"));
    EXPECT_THAT(accessor, testing::HasContents(CanonPath("nested/change"), "after"));
    EXPECT_FALSE(accessor->pathExists(CanonPath("remove")));
}

TEST(LocalStore, storeDir_absolutePath)
{
    std::filesystem::path storeDir =
#ifdef _WIN32
        "C:\\";
#else
        "/";
#endif
    storeDir /= "nix";
    storeDir /= "store";
    LocalStoreConfig config{"", {{"store", storeDir.string()}}};
    EXPECT_EQ(config.storeDir, storeDir.string());
}

TEST(LocalStore, storeDir_relativePath_rejected)
{
    EXPECT_THROW(LocalStoreConfig("", {{"store", (std::filesystem::path{"nix"} / "store").string()}}), UsageError);
}

TEST(LocalStore, storeDir_empty_rejected)
{
    EXPECT_THROW(LocalStoreConfig("", {{"store", ""}}), UsageError);
}

TEST(LocalStore, constructConfig_rootQueryParam)
{
#ifdef _WIN32
    constexpr std::string_view root = "C:\\foo\\bar";
#else
    constexpr std::string_view root = "/foo/bar";
#endif
    LocalStoreConfig config{
        "",
        {
            {
                "root",
                std::string{root},
            },
        },
    };

    EXPECT_EQ(config.rootDir.get(), std::optional<AbsolutePath>{std::string{root}});
}

TEST(LocalStore, constructConfig_rootPath)
{
#ifdef _WIN32
    constexpr std::string_view root = "C:\\foo\\bar";
#else
    constexpr std::string_view root = "/foo/bar";
#endif
    LocalStoreConfig config{std::string{root}, {}};

    EXPECT_EQ(config.rootDir.get(), std::optional<AbsolutePath>{std::string{root}});
}

TEST(LocalStore, constructConfig_to_string)
{
    LocalStoreConfig config{"", {}};
    EXPECT_EQ(config.getReference().to_string(), "local");
}

} // namespace nix

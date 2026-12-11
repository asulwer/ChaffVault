#include "FolderIO.h"

#include <algorithm>
#include <filesystem>
#include <system_error>

namespace fs = std::filesystem;

namespace folderio {

namespace {

constexpr int kMaxDepth = 256;

std::string Relative(const fs::path& rel)
{
    std::string s = platform::FromPath(rel);
    std::replace(s.begin(), s.end(), '\\', '/');
    return s;
}

void Walk(const fs::path& root, const fs::path& rel, int depth, Listing& out)
{
    if (depth > kMaxDepth) throw chaff::Error("The folder is nested too deeply: " + platform::FromPath(root / rel));
    std::error_code ec;
    std::vector<fs::directory_entry> children;
    for (fs::directory_iterator it(root / rel, ec), end; !ec && it != end; it.increment(ec)) children.push_back(*it);
    if (ec) throw chaff::Error("This folder cannot be read: " + platform::FromPath(root / rel) + " (" + ec.message() + ")");
    std::sort(children.begin(), children.end(),
              [](const fs::directory_entry& a, const fs::directory_entry& b) { return a.path().filename() < b.path().filename(); });
    for (const fs::directory_entry& c : children) {
        const fs::path childRel = rel / c.path().filename();
        // symlink_status: links (and Windows junctions) are seen as themselves, never followed.
        const fs::file_status st = c.symlink_status(ec);
        if (ec) throw chaff::Error("This item cannot be read: " + platform::FromPath(c.path()) + " (" + ec.message() + ")");
        const bool dir = st.type() == fs::file_type::directory, file = st.type() == fs::file_type::regular;
        if (!dir && !file) { ++out.skipped; continue; }
        chaff::FolderEntry e;
        e.path = Relative(childRel);
        e.isDir = dir;
        std::string why;
        if (!chaff::IsSafeFolderPath(e.path, &why))
            throw chaff::Error("This name cannot be stored in a locked folder (" + why + "): " + platform::FromPath(c.path()));
        if (file) {
            e.size = (uint64_t)c.file_size(ec);
            if (ec) throw chaff::Error("This file cannot be read: " + platform::FromPath(c.path()) + " (" + ec.message() + ")");
            ++out.files;
            out.bytes += e.size;
            out.entries.push_back(std::move(e));
        } else {
            ++out.dirs;
            out.entries.push_back(std::move(e));
            Walk(root, childRel, depth + 1, out);
        }
    }
}

} // namespace

Listing ListFolder(const std::string& rootUtf8)
{
    Listing l;
    Walk(platform::ToPath(rootUtf8), fs::path(), 0, l);
    l.streamSize = chaff::FolderStreamSize(l.entries);
    return l;
}

std::unique_ptr<chaff::ByteSource> OpenInput(const std::string& pathUtf8)
{
    std::error_code ec;
    if (!fs::is_directory(platform::ToPath(pathUtf8), ec)) return std::make_unique<platform::FileSource>(pathUtf8);
    Listing l = ListFolder(pathUtf8);
    const fs::path root = platform::ToPath(pathUtf8);
    std::vector<chaff::FolderEntry> entries = l.entries;
    return std::make_unique<chaff::FolderSource>(std::move(l.entries), [root, entries](size_t i) {
        return std::unique_ptr<chaff::ByteSource>(
            std::make_unique<platform::FileSource>(platform::FromPath(root / platform::ToPath(entries[i].path))));
    });
}

bool IsInside(const std::string& pathUtf8, const std::string& folderUtf8)
{
    if (pathUtf8.empty() || folderUtf8.empty()) return false;
    std::error_code ec;
    const fs::path p = fs::absolute(platform::ToPath(pathUtf8), ec).lexically_normal();
    const fs::path f = fs::absolute(platform::ToPath(folderUtf8), ec).lexically_normal();
    if (ec) return false;
    auto pi = p.begin();
    for (auto fi = f.begin(); fi != f.end(); ++fi, ++pi) {
        if (fi->empty()) continue;   // trailing separator
        if (pi == p.end()) return false;
#ifdef _WIN32
        if (_wcsicmp(fi->c_str(), pi->c_str()) != 0) return false;
#else
        if (*fi != *pi) return false;
#endif
    }
    return true;
}

// =============================================================================================
// Writing an unlocked folder
// =============================================================================================
class UnlockOutput::Writer : public chaff::FolderTarget {
public:
    explicit Writer(const fs::path& final) : m_final(final)
    {
        // A temporary name next to the result: same volume, so the final rename is one step.
        const std::vector<uint8_t> r = chaff::NoiseBytes(6);
        static const char* hex = "0123456789abcdef";
        std::string tag;
        for (uint8_t b : r) { tag += hex[b >> 4]; tag += hex[b & 15]; }
        m_temp = final.parent_path() / platform::ToPath("~ChaffVault unlocking " + tag);
        std::error_code ec;
        if (!fs::create_directory(m_temp, ec) || ec)
            throw chaff::Error("Cannot create a folder in " + platform::FromPath(final.parent_path()) +
                               (ec ? " (" + ec.message() + ")" : std::string()));
    }
    ~Writer() override
    {
        m_sink.reset();
        if (!m_committed) {
            std::error_code ec;
            fs::remove_all(m_temp, ec);   // only ever the temporary folder made above
        }
    }
    void MakeDir(const std::string& path) override
    {
        std::error_code ec;
        if (!fs::create_directory(m_temp / platform::ToPath(path), ec) || ec)
            throw chaff::Error("Cannot create the folder " + path + (ec ? " (" + ec.message() + ")" : std::string()));
    }
    chaff::ByteSink& BeginFile(const std::string& path, uint64_t) override
    {
        const fs::path p = m_temp / platform::ToPath(path);
        std::error_code ec;
        if (fs::exists(fs::symlink_status(p, ec))) throw chaff::Error("The name appears twice: " + path);
        m_sink = std::make_unique<platform::FileSink>(platform::FromPath(p));
        return *m_sink;
    }
    void EndFile() override
    {
        m_sink->Commit();
        m_sink.reset();
    }
    // Renames the folder into place; returns where it went.
    std::string Commit()
    {
        fs::path dest = m_final;
        std::error_code ec;
        for (int i = 2; fs::exists(fs::symlink_status(dest, ec)); ++i) {
            if (i > 9999) throw chaff::Error("Cannot find a free name for the unlocked folder.");
            dest = m_final.parent_path() / platform::ToPath(platform::FromPath(m_final.filename()) + " (" + std::to_string(i) + ")");
        }
        fs::rename(m_temp, dest, ec);
        if (ec) throw chaff::Error("Cannot rename the unlocked folder to " + platform::FromPath(dest) + " (" + ec.message() + ")");
        m_committed = true;
        return platform::FromPath(dest.make_preferred());
    }
private:
    fs::path m_final, m_temp;
    std::unique_ptr<platform::FileSink> m_sink;
    bool m_committed = false;
};

UnlockOutput::UnlockOutput(std::string outUtf8, bool replaceFile)
    : m_out(std::move(outUtf8)), m_final(m_out), m_replaceFile(replaceFile) {}

UnlockOutput::~UnlockOutput()
{
    m_extract.reset();
    m_writer.reset();   // removes the temporary folder unless committed
}

void UnlockOutput::Decide()
{
    m_decided = true;
    m_folder = chaff::IsFolderStream(m_probe.data(), m_probe.size());
    if (m_folder) {
        m_writer = std::make_unique<Writer>(platform::ToPath(m_out));
        m_extract = std::make_unique<chaff::FolderExtractor>(*m_writer);
        m_extract->Write(m_probe.data(), m_probe.size());
    } else {
        if (!m_replaceFile && platform::FileExists(m_out)) throw chaff::Error(m_out + " already exists.");
        m_file = std::make_unique<platform::FileSink>(m_out);
        m_file->Write(m_probe.data(), m_probe.size());
    }
    m_probe.clear();
    m_probe.shrink_to_fit();
}

void UnlockOutput::Write(const uint8_t* data, size_t len)
{
    if (!m_decided) {
        const size_t n = std::min(len, chaff::kFolderProbeSize - m_probe.size());
        m_probe.insert(m_probe.end(), data, data + n);
        data += n; len -= n;
        if (m_probe.size() < chaff::kFolderProbeSize) return;
        Decide();
    }
    if (!len) return;
    if (m_folder) m_extract->Write(data, len);
    else m_file->Write(data, len);
}

void UnlockOutput::Commit()
{
    if (!m_decided) Decide();
    if (m_folder) {
        m_extract->Finish();
        m_final = m_writer->Commit();
    } else {
        m_file->Commit();
    }
}

uint64_t UnlockOutput::Files() const { return m_extract ? m_extract->Files() : 0; }
uint64_t UnlockOutput::Dirs() const { return m_extract ? m_extract->Dirs() : 0; }

} // namespace folderio

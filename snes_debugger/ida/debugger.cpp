#include "connection.hpp"
#include "../../snes_hint.hpp"
#include <algorithm>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <segment.hpp>
#include <sstream>
#include <netnode.hpp>
#include <vector>
#include <thread>
#include <ida.hpp>
#include <idp.hpp>
#include <loader.hpp>
#include <dbg.hpp>
#include <bytes.hpp>
#include <offset.hpp>
#include <name.hpp>
#include <auto.hpp>
#include "../../snes_opcode.hpp"

namespace {
constexpr ea_t bus_size = 1u << 24;
const char *classes[] = {"CPU", "PPU", "DMA", nullptr};
const char *const status_bits[8] = {"CF", "ZF", "IF", "DF", "XF", "MF", "VF", "NF"};
enum RegisterIndex { PC, SP, A, X, Y, DIRECT_PAGE, DB, P, E, PBR,
                     A_ADDR, X_ADDR, Y_ADDR, D_ADDR, cpu_register_count };
register_info_t registers[] = {
    {"PC", REGISTER_IP | REGISTER_ADDRESS, 1, dt_dword},
    {"SP", REGISTER_SP | REGISTER_ADDRESS, 1, dt_dword},
    {"A", 0, 1, dt_word}, {"X", 0, 1, dt_word}, {"Y", 0, 1, dt_word},
    {"D", 0, 1, dt_word}, {"DB", 0, 1, dt_byte}, {"P", 0, 1, dt_byte, status_bits, 0xff},
    {"E", 0, 1, dt_byte},
    {"PBR", 0, 1, dt_byte},
    {"A_ADDR", REGISTER_READONLY | REGISTER_ADDRESS, 1, dt_dword},
    {"X_ADDR", REGISTER_READONLY | REGISTER_ADDRESS, 1, dt_dword},
    {"Y_ADDR", REGISTER_READONLY | REGISTER_ADDRESS, 1, dt_dword},
    {"D_ADDR", REGISTER_READONLY | REGISTER_ADDRESS, 1, dt_dword},
    {"FORCED_BLANK", 0, 2, dt_byte}, {"BRIGHTNESS", 0, 2, dt_byte}, {"BG_MODE", 0, 2, dt_byte},
    {"TM", 0, 2, dt_byte}, {"TS", 0, 2, dt_byte}, {"VRAM_ADDR", 0, 2, dt_word},
    {"CGRAM_ADDR", 0, 2, dt_byte}, {"OAM_ADDR", REGISTER_READONLY, 2, dt_word},
    {"SCANLINE", REGISTER_READONLY, 2, dt_word}, {"DOT", REGISTER_READONLY, 2, dt_word},
#define DMA_CHANNEL(n) {"DMA" #n "_SRC", REGISTER_READONLY | REGISTER_ADDRESS, 4, dt_dword}, \
                       {"DMA" #n "_PORT", REGISTER_READONLY | REGISTER_ADDRESS, 4, dt_word}, \
                       {"DMA" #n "_LEN", REGISTER_READONLY, 4, dt_word}
    DMA_CHANNEL(0), DMA_CHANNEL(1), DMA_CHANNEL(2), DMA_CHANNEL(3),
    DMA_CHANNEL(4), DMA_CHANNEL(5), DMA_CHANNEL(6), DMA_CHANNEL(7)
#undef DMA_CHANNEL
};
constexpr int register_count = qnumber(registers);

unsigned hex_value(const char *begin, const char *end) {
    unsigned value;
    auto r = std::from_chars(begin, end, value, 16);
    if (r.ec != std::errc{} || r.ptr != end) throw std::runtime_error("Invalid hexadecimal reply.");
    return value;
}

class Backend final : public plugmod_t, public event_listener_t {
    Connection link;
    std::string rom;
    ea_t stopped_bus_pc = BADADDR;
    meminfo_vec_t layout;
    void load_layout() {
        layout.clear();
        for (int i = 0; i < get_segm_qty(); ++i) {
            segment_info_t seg;
            if (!get_segment_info_by_num(&seg, i, GSI_NAME | GSI_SCLASS) || seg.is_debugger_segm()) continue;
            memory_info_t m;
            m.start_ea = seg.start_ea;
            m.end_ea = seg.end_ea;
            m.name = seg.get_name();
            m.sclass = seg.get_sclass();
            m.sbase = seg.para();
            m.bitness = seg.get_bitness();
            m.perm = seg.get_perm();
            layout.push_back(m);
        }
        std::istringstream in(link.request("MAP"));
        ea_t start, size;
        std::string name;
        while (in >> std::hex >> start >> size >> name) {
            memory_info_t m;
            m.start_ea = start;
            m.end_ea = start + size;
            m.bitness = 1;
            m.name = name.c_str();
            m.sclass = "DATA";
            m.perm = SEGPERM_READ | SEGPERM_WRITE;
            layout.push_back(m);
        }
    }

    ea_t limit(ea_t ea) const {
        if (ea < bus_size) return bus_size;
        for (const auto &region : layout)
            if (region.contains(ea)) return region.end_ea;
        return ea;
    }

    int check_breakpoint(bpttype_t type, ea_t ea, int len) const {
        if (type == BPT_EXEC) {
            if (ea >= bus_size) return BPT_BAD_ADDR;
            return len > 1 ? BPT_BAD_LEN : BPT_OK;
        }
        if (type != BPT_READ && type != BPT_WRITE && type != BPT_RDWR) return BPT_BAD_TYPE;
        if (len < 1) return BPT_BAD_LEN;
        if (ea >= bus_size && layout.empty()) return BPT_OK;
        return ea_t(len) <= limit(ea) - ea ? BPT_OK : BPT_BAD_ADDR;
    }
    resume_mode_t mode = RESMOD_NONE;
    bool stepping = false;
    std::string ready_stop;
    bool waiting = false;
    event_id_t pending = NO_EVENT;

    static constexpr char width_title[] = "SNES operand width mismatches";
    static constexpr char width_action[] = "mesen_snes:width_mismatches";
    static constexpr char width_node[] = "$ mesen_snes.operand_widths";
    bool width_records = true;
    bool widths_changed = false;
    bool width_view_dirty = false;
    // Keep executed starts independently of immediate width, including fixed-width opcodes.
    static constexpr char starts_tag = 'E';
    // Opcode the emulator fetched at a newly executed start. A live patch (the
    // scene workflow's spin NOPs) makes the CPU fall through bytes the database
    // still decodes differently; the width table must not call those mismatches.
    static constexpr char fetched_tag = 'F';
    bool record_start(ea_t ea, unsigned opcode = 0) {
        netnode observations(width_node, 0, true);
        const auto key = ea2node(ea & ~ea_t(31));
        const nodeidx_t bit = nodeidx_t(1) << (ea & 31);
        const auto previous = observations.altval(key, starts_tag);
        if (previous & bit) return false;
        if (!observations.altset(key, previous | bit, starts_tag)) return false;
        widths_changed = true;
        if (opcode) observations.altset_ea(ea, opcode, fetched_tag);
        return true;
    }

    // One observation per mapped instruction. Keep both widths for mixed-mode code.
    void check_operand_width(ea_t ea, uint64_t record) {
        const unsigned bytes = unsigned(record >> 40);
        const unsigned flag = (record >> 32) & 0xff;
        if ((bytes != 1 && bytes != 2) || (flag != 0x10 && flag != 0x20) || !is_mapped(ea)) return;
        const unsigned opcode = (record >> 24) & 0xff;
        if (get_db_byte(ea) != opcode) return;
        netnode observations(width_node, 0, true);
        const nodeidx_t key = ea2node(ea);
        const nodeidx_t previous = observations.altval(key);
        const nodeidx_t instruction = (opcode << 8) | flag;
        const nodeidx_t mask = (previous >> 2) == instruction ? previous & 3 : 0;
        const nodeidx_t value = (instruction << 2) | mask | bytes;
        if (value != previous && observations.altset(key, value)) widths_changed = true;
    }

    static constexpr char execution_title[] = "SNES executed instructions";
    static constexpr char execution_action[] = "mesen_snes:executed";
    static constexpr char status_tag = 'S';
    bool execution_dirty = false;
    qtimer_t execution_timer = nullptr;

    struct ExecutionChooser final : chooser_t {
        static constexpr int widths[] = {CHCOL_HEX | 12, 12, 36, 12, 5, 9, 7, 7};
        static constexpr const char *headers[] = {"IDA address", "Bus PC", "IDA instruction", "NVMXDIZC", "E", "Direct", "DBR", "PBR"};
        std::vector<ea_t> rows;
        netnode observations{width_node};
        netnode processor{snes_processor_node};
        ExecutionChooser() : chooser_t(CH_CAN_REFRESH, qnumber(widths), widths, headers, execution_title) {}
        const void *get_obj_id(size_t *len) const override {
            *len = sizeof(execution_title) - 1;
            return execution_title;
        }
        bool idaapi init() override {
            rows.clear();
            observations = netnode(width_node);
            if (observations == BADNODE) return true;
            for (auto k = observations.altfirst(starts_tag); k != BADNODE; k = observations.altnext(k, starts_tag)) {
                auto bits = observations.altval(k, starts_tag);
                for (ea_t ea = node2ea(k); bits; ++ea, bits >>= 1)
                    if (bits & 1) rows.push_back(ea);
            }
            // A width can be sampled at a stopped PC before the instruction executes.
            // Only the executed-start bitmap establishes coverage.
            std::sort(rows.begin(), rows.end());
            return true;
        }
        cbret_t idaapi refresh(ssize_t n) override {
            ea_t ea = get_ea(size_t(n));
            init();
            auto it = std::lower_bound(rows.begin(), rows.end(), ea);
            return cbret_t(it == rows.end() ? NO_SELECTION : ssize_t(it - rows.begin()));
        }
        size_t idaapi get_count() const override { return rows.size(); }
        ea_t idaapi get_ea(size_t n) const override { return n < rows.size() ? rows[n] : BADADDR; }
        cbret_t idaapi enter(size_t n) override {
            if (n < rows.size()) jumpto(rows[n]);
            return cbret_t();
        }
        void idaapi get_row(qstrvec_t *cols, int *, chooser_item_attrs_t *, size_t n) const override {
            if (n >= rows.size()) return;
            ea_t ea = rows[n];
            auto &c = *cols;
            c[0].sprnt("%06llX", static_cast<unsigned long long>(ea));
            for (int i : {1, 4, 5, 6, 7}) c[i] = "?";
            c[3] = "????????";
            const auto opcode = get_db_byte(ea);
            uint64_t regs = processor == BADNODE ? 0 : processor.altval_ea(ea, MESEN_REG_TAG);
            uint64_t status = observations.altval_ea(ea, status_tag);
            auto width = observations.altval_ea(ea);
            if ((regs && uint8_t(regs >> 24) != opcode) || (status && uint8_t(status >> 24) != opcode)
                || (!regs && !status && width && (width >> 10) != opcode)) {
                c[2] = "Opcode changed";
                return;
            }
            if (is_code(get_flags(ea))) generate_disasm_line(&c[2], ea, GENDSM_REMOVE_TAGS);
            else c[2].sprnt("%02X (not an IDA instruction head)", unsigned(opcode));
            if ((regs >> 59) == (MESEN_REG_MARKER >> 59)) {
                if (regs & MESEN_PB_MIXED) c[1] = c[7] = "*";
                else {
                    c[1].sprnt("%06X", unsigned(regs & 0xFFFFFF));
                    c[7].sprnt("%02X", unsigned((regs >> 16) & 255));
                }
                if (regs & MESEN_D_MIXED) c[5] = "*";
                else c[5].sprnt("%04X", unsigned((regs >> 32) & 65535));
                if (regs & MESEN_DB_MIXED) c[6] = "*";
                else c[6].sprnt("%02X", unsigned((regs >> 48) & 255));
            }
            if (status) {
                for (int bit = 0; bit <= 8; ++bit) {
                    char value = (status >> (41 + bit)) & 1 ? '*' : '0' + ((status >> (32 + bit)) & 1);
                    if (bit == 8) c[4][0] = value;
                    else c[3][7 - bit] = value;
                }
            }
            if (width && (width >> 10) == opcode) {
                int pos = (width & (0x20 << 2)) ? 2 : 3;
                if ((width & 3) == 3) c[3][pos] = '*';
                else if (c[3][pos] == '?') c[3][pos] = (width & 1) ? '1' : '0';
            }
        }
        static int idaapi poll(void *data) {
            auto &backend = *static_cast<Backend *>(data);
            auto *view = static_cast<ExecutionChooser *>(::get_chooser_obj(execution_title));
            if (!view) {
                backend.execution_timer = nullptr;
                return -1;
            }
            if (backend.execution_dirty) {
                backend.execution_dirty = false;
                view->init();
                refresh_chooser(execution_title);
            }
            return 500;
        }
    };
    struct ExecutionAction final : action_handler_t {
        Backend &backend;
        explicit ExecutionAction(Backend &b) : backend(b) {}
        int idaapi activate(action_activation_ctx_t *) override {
            (new ExecutionChooser())->choose();
            if (!backend.execution_timer)
                backend.execution_timer = register_timer(500, ExecutionChooser::poll, &backend);
            return 0;
        }
        action_state_t idaapi update(action_update_ctx_t *) override { return AST_ENABLE_FOR_IDB; }
    } execution_handler{*this};

    struct WidthChooser final : chooser_t {
        static constexpr int widths[] = {CHCOL_HEX | 12, 18, 20, 20, 14, 12, 28};
        static constexpr const char *headers[] = {"IDA address", "Instruction", "IDA database width", "Emulated width", "Emulated flag", "Emulated PC", "Conflict"};
        struct Row { ea_t ea; unsigned database, observed; char flag; ea_t pc; };
        std::vector<Row> rows;
        std::vector<std::pair<ea_t, int>> decoded_sizes;
        size_t next_size = 0;
        Backend &backend;
        netnode processor_state{snes_processor_node};
        int instruction_size(ea_t ea) const {
            return get_op_size(m65816_OpMode[get_db_byte(ea)], stored_mode_flags(processor_state, ea));
        }

        uint32 revision = 0;
        explicit WidthChooser(Backend &b) : chooser_t(CH_CAN_REFRESH | CH_CAN_DEL, qnumber(widths), widths, headers, width_title), backend(b) {}

        // Delete clears the persisted records behind a row so a false positive
        // (e.g. a live-patched spin NOP) stops coming back on every trace.
        cbret_t idaapi del(size_t n) override {
            if (n >= rows.size()) return cbret_t();
            const Row row = rows[n];
            netnode observations(width_node, 0, true);
            if (row.ea != row.pc) {
                observations.altdel_ea(row.pc);
                observations.altdel_ea(row.pc, fetched_tag);
                const auto key = ea2node(row.pc & ~ea_t(31));
                const auto bit = nodeidx_t(1) << (row.pc & 31);
                const auto bits = observations.altval(key, starts_tag);
                if (bits & bit) observations.altset(key, bits & ~bit, starts_tag);
            } else {
                observations.altdel_ea(row.ea);
            }
            backend.width_view_dirty = true;
            return cbret_t(ssize_t(n), ALL_CHANGED);
        }

        static int idaapi poll(void *data) {
            auto *chooser = static_cast<WidthChooser *>(::get_chooser_obj(width_title));
            if (!chooser) {
                static_cast<Backend *>(data)->width_timer = nullptr;
                return -1;
            }
            auto &view = *chooser;
            if (view.backend.width_view_dirty || view.revision != inf_get_database_change_count() || view.width_edited()) {
                view.rebuild();
                refresh_chooser(width_title);
            }
            return 250;
        }
        const void *get_obj_id(size_t *len) const override {
            *len = sizeof(width_title) - 1;
            return width_title;
        }
        // Processor-private M/X edits can change decoding without changing the IDB revision.
        // Bound the work per UI tick even for a large execution trace.
        bool width_edited() {
            const size_t count = std::min<size_t>(128, decoded_sizes.size());
            for (size_t i = 0; i < count; ++i) {
                const auto [ea, size] = decoded_sizes[next_size];
                next_size = (next_size + 1) % decoded_sizes.size();
                if (instruction_size(ea) != size) return true;
            }
            return false;
        }
        void rebuild() {
            decoded_sizes.clear();
            next_size = 0;
            backend.width_view_dirty = false;
            revision = inf_get_database_change_count();
            rows.clear();
            netnode observations(width_node);
            if (observations == BADNODE) return;
            for (auto key = observations.altfirst(); key != BADNODE; key = observations.altnext(key)) {
                const ea_t ea = node2ea(key);
                const auto value = observations.altval(key);
                // Older databases stored only width-sensitive observations.
                if (is_tail(get_flags(ea))) {
                    const auto bits = observations.altval(ea2node(ea & ~ea_t(31)), starts_tag);
                    if (!(bits & (nodeidx_t(1) << (ea & 31)))) add_overlap(ea);
                    continue;
                }
                if (!is_code(get_flags(ea)) || get_db_byte(ea) != (value >> 10)) continue;
                const int size = instruction_size(ea);
                decoded_sizes.emplace_back(ea, size);
                if (size != 2 && size != 3) continue;
                const unsigned database = unsigned(size - 1);
                const unsigned opposite = 3 - database;
                if (value & opposite)
                    rows.push_back({ea, database, unsigned(value & 3), (value & (0x20 << 2)) ? 'M' : 'X', ea});
            }
            for (auto key = observations.altfirst(starts_tag); key != BADNODE; key = observations.altnext(key, starts_tag)) {
                auto bits = observations.altval(key, starts_tag);
                for (ea_t ea = node2ea(key); bits; ++ea, bits >>= 1) {
                    if (!(bits & 1) || !is_tail(get_flags(ea))) continue;
                    // A live-patched head (the workflow's spin NOPs) falls into what
                    // the database still decodes as a tail. The fetched opcode tells
                    // patched execution apart from a genuine misaligned branch.
                    const auto fetched = observations.altval_ea(ea, fetched_tag);
                    if (fetched && uint8_t(fetched) != get_db_byte(ea)) continue;
                    add_overlap(ea);
                }
            }
            std::sort(rows.begin(), rows.end(), [](const Row &a, const Row &b) {
                return a.ea != b.ea ? a.ea < b.ea : a.pc < b.pc;
            });
        }
        void add_overlap(ea_t pc) {
            const ea_t head = get_item_head(pc);
            if (head >= pc || !is_code(get_flags(head))) return;
            const int size = instruction_size(head);
            decoded_sizes.emplace_back(head, size);
            if (size > 0 && pc - head < ea_t(size))
                rows.push_back({head, 0, 0, 0, pc});
        }
        bool idaapi init() override {
            rebuild();

            return true;
        }
        cbret_t idaapi refresh(ssize_t n) override {
            const ea_t selected = get_ea(size_t(n));
            const ea_t pc = selected == BADADDR ? BADADDR : rows[n].pc;
            rebuild();
            for (size_t i = 0; i < rows.size(); ++i)
                if (rows[i].ea == selected && rows[i].pc == pc) return cbret_t(i);
            return cbret_t(NO_SELECTION);
        }
        size_t idaapi get_count() const override { return rows.size(); }
        void idaapi get_row(qstrvec_t *cols, int *, chooser_item_attrs_t *, size_t n) const override {
            if (n >= rows.size()) return;
            const auto &row = rows[n];
            (*cols)[0].sprnt("%06llX", static_cast<unsigned long long>(row.ea));
            (*cols)[1] = PH.get_canon_mnem(itype2opcode[get_db_byte(row.ea)]);
            (*cols)[5].sprnt("%06llX", static_cast<unsigned long long>(row.pc));
            if (row.ea != row.pc) {
                (*cols)[6] = "Executed inside instruction";
                return;
            }
            (*cols)[6] = "Operand width";
            (*cols)[2].sprnt("%u bits", row.database * 8);
            if (row.observed == 3) {
                (*cols)[3] = "8 and 16 bits";
                (*cols)[4].sprnt("%c=1 and 0", row.flag);
            } else {
                (*cols)[3].sprnt("%u bits", row.observed * 8);
                (*cols)[4].sprnt("%c=%d", row.flag, row.observed == 1);
            }
        }
        ea_t idaapi get_ea(size_t n) const override { return n < rows.size() ? rows[n].ea : BADADDR; }
        cbret_t idaapi enter(size_t n) override {
            if (n < rows.size()) jumpto(rows[n].ea);
            return cbret_t();
        }
    };

    qtimer_t width_timer = nullptr;
    void show_widths() {
        (new WidthChooser(*this))->choose();
        if (!width_timer) width_timer = register_timer(250, WidthChooser::poll, this);
    }

    int review_request = -1;
    bool ask_before_review = true;
    struct ReviewWidths final : ui_request_t {
        Backend &backend;
        explicit ReviewWidths(Backend &b) : backend(b) {}
        bool idaapi run() override {
            backend.review_request = -1;
            if (find_widget(width_title)) return false;
            size_t count;
            {
                WidthChooser snapshot(backend);
                snapshot.rebuild();
                count = snapshot.get_count();
            }
            if (count && (!backend.ask_before_review || ask_yn(ASKBTN_NO,
                    "This database has %zu SNES disassembly conflict%s. Open the table?",
                    count, count == 1 ? "" : "s") == ASKBTN_YES))
                backend.show_widths();
            return false;
        }
    };
    void schedule_width_review(bool ask) {
        if (!is_idaq() || netnode(width_node) == BADNODE) return;
        if (review_request == -1) {
            ask_before_review = ask;
            review_request = execute_ui_requests(new ReviewWidths(*this), nullptr);
        } else if (!ask) {
            ask_before_review = false;
        }
    }
    struct WidthAction final : action_handler_t {
        Backend &backend;
        explicit WidthAction(Backend &b) : backend(b) {}
        int idaapi activate(action_activation_ctx_t *) override {
            backend.show_widths();
            return 0;
        }
        action_state_t idaapi update(action_update_ctx_t *) override { return AST_ENABLE_FOR_IDB; }
    } width_handler{*this};
    struct AnalysisListener final : event_listener_t {
        Backend &backend;
        explicit AnalysisListener(Backend &b) : backend(b) {}
        ssize_t idaapi on_event(ssize_t code, va_list) override {
            // Redefining an item can move an instruction boundary while the old
            // address still decodes to the same number of bytes.
            switch (code) {
            case idb_event::destroyed_items:
            case idb_event::make_code:
            case idb_event::make_data:
            case idb_event::byte_patched:
            case idb_event::auto_empty:
                backend.width_view_dirty = true;
                break;
            }
            return 0;
        }
    } analysis_listener{*this};
    void refresh_widths() {
        if (widths_changed) execution_dirty = width_view_dirty = true;
        widths_changed = false;
    }
    void apply_executed_record(uint64_t record) {
        ea_t ea = use_mapping(record & 0xffffff);
        if (!is_mapped(ea)) return;
        if ((record >> 56) == 0xE0) {
            if (get_db_byte(ea) != uint8_t(record >> 24)) return;
            netnode observations(width_node, 0, true);
            uint64_t old = observations.altval_ea(ea, status_tag);
            if (old && uint8_t(old >> 24) == uint8_t(record >> 24)) {
                const uint64_t mixed = ((record >> 41) | ((record ^ old) >> 32)) & 0x1FF;
                record = old | (mixed << 41);
            }
            if (old != record && observations.altset_ea(ea, record, status_tag)) execution_dirty = true;
            record_start(ea, unsigned(record >> 24));
            return;
        }
        if ((record >> 58) == (MESEN_REG_MARKER >> 58)) {
            if (get_db_byte(ea) != uint8_t(record >> 24)) return;
            netnode state(snes_processor_node, 0, true);
            uint64_t old = state.altval_ea(ea, MESEN_REG_TAG);
            if (old && uint8_t(old >> 24) == uint8_t(record >> 24)) {
                // Merge mirrors, batches, sessions and re-sent exit records.
                uint64_t diff = old ^ record;
                record = old | (record & (MESEN_D_MIXED | MESEN_DB_MIXED));
                if (uint16_t(diff >> 32)) record |= MESEN_D_MIXED;
                if (uint8_t(diff >> 48)) record |= MESEN_DB_MIXED;
                if (uint8_t(diff >> 16)) record |= MESEN_PB_MIXED;
            }
            if (record != old && state.altset_ea(ea, record, MESEN_REG_TAG)) {
                execution_dirty = true;
                plan_ea(ea);
            }
            return;
        }
        record_start(ea, unsigned(record >> 24));
        if (is_unknown(get_flags(ea))) {
            // Decode newly discovered immediates before comparing their database length.
            if ((record >> 40) == 0 || !create_insn(ea)) auto_make_code(ea);
        }
        check_operand_width(ea, record);
    }

    std::filesystem::path exit_map;
    void enable_exit_map() {
        std::string id;
        try {
            id = link.request("EXITMAP");
        } catch (const std::runtime_error &ex) {
            if (std::string(ex.what()) == "ERR Unknown command") return;
            throw;
        }
        if (id.size() != 32 || id.find_first_not_of("0123456789abcdef") != std::string::npos)
            throw std::runtime_error("Invalid Mesen session identifier.");
        exit_map = Connection::bridge_directory() / ("exit-" + id + ".bin");
    }

    void import_exit_map() {
        if (exit_map.empty()) return;
        std::ifstream file(exit_map, std::ios::binary);
        if (!file) return;
        uint64_t record;
        while (file.read(reinterpret_cast<char *>(&record), sizeof(record))) apply_executed_record(record);
        if (!file.eof() || file.gcount() != 0) msg("MesenCE: incomplete exit code map.\n");
        file.close();
        std::error_code ec;
        std::filesystem::remove(exit_map, ec);
        if (ec) msg("MesenCE: could not remove the imported exit code map.\n");
        exit_map.clear();
    }

    void import_executed_code() {
        while (true) {
            std::string reply;
            try {
                reply = link.request(width_records ? "CODEWIDTHS" : "CODEMAP");
            } catch (const std::runtime_error &ex) {
                if (!width_records || std::string(ex.what()) != "ERR Unknown command") throw;
                width_records = false;
                msg("MesenCE: update the bridge-enabled emulator to enable M/X width warnings.\n");
                continue;
            }
            std::istringstream batch(reply);
            uint64_t record;
            unsigned count = 0;
            while (batch >> std::hex >> record) {
                apply_executed_record(record);
                ++count;
            }
            if (count < 1024) break;
        }
    }

    void wait_for_mesen() {
        if (link.try_open(port)) return;
        show_wait_box("Waiting for MesenCE...\nOpen the bridge-enabled emulator to start debugging.");
        struct WaitBox { ~WaitBox() { hide_wait_box(); } } box;
        while (!user_cancelled()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            if (link.try_open(port)) return;
        }
        throw std::runtime_error("MesenCE startup cancelled.");
    }

    void begin_session(const std::string &command, bool wait_for_emulator = false) {
        reset();
        try {
            if (wait_for_emulator) wait_for_mesen();
            else link.open(port);
            link.request(command);
            rom = link.request("INFO");
            enable_exit_map();
            load_layout();
            session_active = true;
            pending = PROCESS_STARTED;
        } catch (...) {
            reset();
            throw;
        }
    }

    bool session_active = false;
    qtimer_t resume_timer = nullptr;
    bool external_resume = false;
    bool legacy_resume = false;

    // IDA stops calling ev_get_debug_event while suspended. Follow Mesen's
    // resume through IDA's normal state transition, without running the CPU twice.
    static int idaapi check_external_resume(void *data) {
        auto &b = *static_cast<Backend *>(data);
        if (!b.session_active || b.waiting || b.pending != NO_EVENT || b.external_resume
            || dbg != &b.descriptor || get_process_state() != DSTATE_SUSP || !b.link.is_open())
            return 100;
        try {
            if (b.legacy_resume) {
                if (b.link.request("STATUS") != "RUN") return 100;
            } else if (b.link.request("RESUMED") != "YES") return 100;
        } catch (const std::exception &ex) {
            if (std::string(ex.what()) == "ERR Unknown command") b.legacy_resume = true;
            return 500;
        }
        b.external_resume = true;
        if (!continue_process()) b.external_resume = false;
        return 100;
    }

    qtimer_t end_review_timer = nullptr;
    static int idaapi after_session(void *data) {
        auto &backend = *static_cast<Backend *>(data);
        backend.end_review_timer = nullptr;
        if (!backend.session_active) backend.schedule_width_review(false);
        return -1;
    }
    void defer_end_review() {
        if (!is_idaq()) return;
        if (end_review_timer) unregister_timer(end_review_timer);
        end_review_timer = register_timer(300, after_session, this);
    }
    int port = 0;
    void reset() {
        link.close();
        import_exit_map();
        if (session_active) {
            session_active = false;
            defer_end_review();
        }
        exit_map.clear();
        rom.clear();
        refresh_widths();
        width_records = true;
        stopped_bus_pc = BADADDR;
        formatted_stack = nullptr;
        layout.clear();
        mode = RESMOD_NONE;
        external_resume = legacy_resume = false;
        stepping = waiting = false;
        ready_stop.clear();
        pending = NO_EVENT;
    }

    void event(gdecode_t *result, debug_event_t *e, int timeout) {
        *result = GDE_NO_EVENT;
        if (!waiting && pending == NO_EVENT) return;
        e->pid = e->tid = 1;
        e->handled = true;
        e->ea = BADADDR;
        if (pending == PROCESS_EXITED) {
            e->set_exit_code(PROCESS_EXITED, 0);
            reset();
        } else if (pending == PROCESS_DETACHED) {
            e->set_eid(PROCESS_DETACHED);
            reset();
        } else {
            std::string state;
            try {
                state.swap(ready_stop);
                if (state.empty()) state = link.request("STATE");
                if (state == "RUN" && timeout != 0) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(timeout < 0 ? 10 : std::min(timeout, 10)));
                    state = link.request("STATE");
                }
            }
            catch (const std::exception &) {
                e->set_exit_code(PROCESS_EXITED, 0);
                reset();
                *result = GDE_ONE_EVENT;
                return;
            }
            if (state == "RUN") return;
            std::istringstream reply(state);
            ea_t bus_pc, hit;
            if (!(reply >> std::hex >> bus_pc)) throw std::runtime_error("Invalid stop address.");
            stopped_bus_pc = bus_pc;
            e->ea = use_mapping(bus_pc);
            if (pending == PROCESS_STARTED || pending == PROCESS_ATTACHED) {
                auto &module = e->set_modinfo(pending);
                module.name = rom.c_str();
                module.base = 0;
                module.size = bus_size;
                module.rebase_to = BADADDR;
            } else if (reply >> hit) {
                auto &bp = e->set_bpt();
                bp.kea = hit;
                if (!(reply >> bp.hea)) bp.hea = hit;
            } else {
                e->set_eid(stepping ? STEP : PROCESS_SUSPENDED);
            }
            if (pending == PROCESS_STARTED) {
                pending = PROCESS_ATTACHED;
                *result = GDE_MANY_EVENTS;
                return;
            }
            pending = NO_EVENT;
            waiting = stepping = false;
            // IDA keeps its own copy of the registers and memory and only re-reads
            // them when its cache is invalidated. Without this a stop leaves the
            // previous run's values in place, so set_reg_val() compares a stale
            // PC/register against the new one and silently skips the write.
            invalidate_dbg_state(DBGINV_REGS | DBGINV_MEMORY);
        }
        *result = GDE_ONE_EVENT;
    }

public:
    using plugmod_t::operator new;
    using plugmod_t::operator delete;

    bool live_address(idd_opinfo_t &info, const insn_t &insn) {
        // A block move has two addresses and no single operand value.
        if (insn.itype == M65816_mvn || insn.itype == M65816_mvp) return false;
        if (insn.Op1.type == o_imm) {
            if (!is_off(get_flags(insn.ea), 0)) return false;
            ea_t target = calc_target(insn.ea + insn.Op1.offb, insn.ea, 0, insn.Op1.value);
            if (target == BADADDR) return false;
            info.ea = use_mapping(target);
            return true;
        }
        ea_t pc = stopped_bus_pc;
        std::ostringstream cmd;
        bool at_pc = pc != BADADDR && insn.ea == use_mapping(pc);
        cmd << "OPERAND " << std::hex << (at_pc ? pc : insn.ea);
        try {
            std::istringstream reply(link.request(cmd.str()));
            ea_t address;
            unsigned width, value;
            if (reply >> std::hex >> address >> width >> value) {
                // Away from PC, use the processor module's M/X width at the hovered instruction.
                if (!at_pc && insn.Op1.type == o_mem && width && insn.Op1.specval != width) {
                    if (insn.Op1.specval == 1) {
                        value &= 0xff;
                        width = 1;
                    } else if (insn.Op1.specval == 2 && width == 1) {
                        std::ostringstream read;
                        read << "READ " << std::hex << ((address + 1) % bus_size) << " 1";
                        auto high = link.request(read.str());
                        if (high.size() != 2) return false;
                        value |= hex_value(high.data(), high.data() + 2) << 8;
                        width = 2;
                    }
                }
                info.ea = use_mapping(address);
                info.value.set_int(value);
                info.value_size = width;
                return true;
            }
            if (insn.Op1.type == o_near && !insn.Op1.specflag1) {
                info.ea = use_mapping(insn.Op1.addr);
                info.value_size = 0;
                return true;
            }
        } catch (const std::exception &) {}
        return false;
    }

    struct OperandListener final : event_listener_t {
        Backend &backend;
        explicit OperandListener(Backend &b) : backend(b) {}
        ssize_t idaapi on_event(ssize_t code, va_list va) override {
            if (code != processor_t::ev_get_idd_opinfo || backend.rom.empty()
                || dbg != &backend.descriptor || get_process_state() != DSTATE_SUSP) return 0;
            auto *info = va_arg(va, idd_opinfo_t*);
            ea_t ea = va_arg(va, ea_t);
            int n = va_arg(va, int);
            (void)va_arg(va, int);
            auto *getreg = va_arg(va, processor_t::regval_getter_t*);
            auto *regs = va_arg(va, const regval_t*);
            insn_t insn;
            if (n < 0 || n >= UA_MAXOP || !decode_insn(&insn, ea)) return 0;
            const auto &op = insn.ops[n];
            info->modified = (insn.get_canon_feature(PH) & (CF_CHG1 << n)) != 0;
            info->value_size = get_dtype_size(op.dtype);
            if (op.type == o_imm) {
                info->value.set_int(op.value);
                if (n == 0) backend.live_address(*info, insn);
                return 1;
            }
            if (op.type == o_reg && op.reg < PH.regs_num) {
                for (int i = 0; i < cpu_register_count; ++i) {
                    if (stricmp(registers[i].name, PH.reg_names[op.reg]) != 0) continue;
                    info->debregidx = i;
                    info->value = getreg(registers[i].name, regs);
                    return 1;
                }
            }
            if (n != 0 || op.type == o_void || op.type == o_reg) return 0;
            return backend.live_address(*info, insn);
        }
    } operands{*this};

    TWidget *formatted_stack = nullptr;
    int stack_request = -1;
    struct FormatStack final : ui_request_t {
        Backend &backend;
        explicit FormatStack(Backend &b) : backend(b) {}
        bool idaapi run() override {
            backend.format_stack(find_widget("Stack view"));
            backend.stack_request = -1;
            return false;
        }
    };
    void schedule_stack_format() {
        if (stack_request != -1 || formatted_stack || rom.empty() || !is_idaq()) return;
        // IDA restores the built-in viewer's saved layout after widget_visible.
        stack_request = execute_ui_requests(new FormatStack(*this), nullptr);
    }
    void format_stack(TWidget *stack) {
        if (!stack || stack == formatted_stack || rom.empty() || dbg != &descriptor) return;
        formatted_stack = stack;
        TWidget *previous = get_current_widget();
        if (previous != stack) activate_widget(stack, true);
        bool ok = get_current_widget() == stack && process_ui_action("hexview:DataByte")
                  && process_ui_action("hexview:Columns1");
        if (ok) process_ui_action("hexview:JumpSP");
        if (previous && previous != stack) activate_widget(previous, true);
        if (!ok) formatted_stack = nullptr;
    }
    struct StackListener final : event_listener_t {
        Backend &backend;
        explicit StackListener(Backend &b) : backend(b) {}
        ssize_t idaapi on_event(ssize_t code, va_list va) override {
            if (code == ui_desktop_applied) {
                (void)va_arg(va, const char *);
                (void)va_arg(va, int);
                if (va_arg(va, int) == 1 && backend.end_review_timer)
                    backend.defer_end_review();
                return 0;
            }
            if (code == ui_preprocess_action) {
                const char *action = va_arg(va, const char *);
                if (action && strcmp(action, "65816:switch_bitmode") == 0)
                    backend.width_view_dirty = true;
                return 0;
            }
            if (code == ui_get_custom_viewer_hint && !backend.rom.empty()
                && dbg == &backend.descriptor && get_process_state() == DSTATE_SUSP) {
                auto *hint = va_arg(va, qstring*);
                auto *view = va_arg(va, TWidget*);
                auto *place = va_arg(va, place_t*);
                auto *lines = va_arg(va, int*);
                insn_t insn;
                if (!hint || !place || !lines || get_widget_type(view) != BWN_DISASM
                    || !is_code(get_flags(place->toea())) || get_item_head(place->toea()) != place->toea()
                    || decode_insn(&insn, place->toea()) <= 0
                    || (insn.Op1.type != o_mem && insn.Op1.type != o_near && insn.Op1.type != o_imm)) return 0;
                if (insn.itype == M65816_mvn || insn.itype == M65816_mvp) {
                    uint64 a, x, y;
                    if (!get_reg_val("A", &a) || !get_reg_val("X", &x) || !get_reg_val("Y", &y))
                        return 0;
                    // The processor presents source first, reversing the encoded bank order.
                    const unsigned source = (unsigned(insn.Op1.value) << 16) | unsigned(x & 0xffff);
                    const unsigned destination = (unsigned(insn.Op2.value) << 16) | unsigned(y & 0xffff);
                    const unsigned count = unsigned(a & 0xffff) + 1;
                    qstring caption;
                    caption.sprnt("CAPTION Source $%06X -> Destination $%06X\nSize %u byte%s ($%X)\n",
                                  source, destination, count, count == 1 ? "" : "s", count);
                    hint->insert(0, caption);
                    size_snes_hint(*hint, lines);
                    return 0;
                }
                idd_opinfo_t info;
                qstring operand;
                if (backend.live_address(info, insn) && print_operand(&operand, insn.ea, 0)
                    && tag_remove(&operand) > 0) {
                    qstring caption, address;
                    address.sprnt("$%06X", unsigned(info.ea));
                    qstring name = get_visible_name(info.ea);
                    if (!name.empty() && name != operand)
                        address.cat_sprnt(" (%s)", name.c_str());
                    caption.sprnt("CAPTION %s = ", operand.c_str());
                    if (info.value_size)
                        caption.cat_sprnt("[%s] = $%0*X", address.c_str(), 2 * info.value_size, unsigned(info.value.ival));
                    else
                        caption.append(address);
                    caption.append('\n');
                    hint->insert(0, caption);
                    size_snes_hint(*hint, lines);
                }
            }
            if (code == ui_widget_visible || code == ui_widget_invisible) {
                auto *w = va_arg(va, TWidget*);
                if (code == ui_widget_invisible && w == backend.formatted_stack)
                    backend.formatted_stack = nullptr;
                if (code == ui_widget_visible && get_widget_type(w) == BWN_STKVIEW)
                    backend.schedule_stack_format();
            }
            return 0;
        }
    } stack_listener{*this};

    debugger_t descriptor = {
        IDD_INTERFACE_VERSION, "mesen_snes", 0x8165, "snes816",
        DBG_FLAG_NEEDPORT | DBG_FLAG_ANYSIZE_HWBPT | DBG_FLAG_SAFE | DBG_FLAG_NOHOST | DBG_FLAG_NOPARAMETERS | DBG_FLAG_NOSTARTDIR |
        DBG_FLAG_CAN_CONT_BPT | DBG_FLAG_FAST_STEP | DBG_HAS_GET_PROCESSES | DBG_HAS_ATTACH_PROCESS |
        DBG_HAS_DETACH_PROCESS | DBG_HAS_REQUEST_PAUSE | DBG_HAS_SET_RESUME_MODE | DBG_HAS_CHECK_BPT | DBG_HAS_MAP_ADDRESS | DBG_HAS_UPDATE_CALL_STACK |
        DBG_HAS_THREAD_SUSPEND | DBG_HAS_THREAD_CONTINUE | DBG_HAS_REXEC,
        classes, 1, registers, qnumber(registers), 4096, nullptr, 0, 0,
        DBG_RESMOD_STEP_INTO | DBG_RESMOD_STEP_OVER | DBG_RESMOD_STEP_OUT
    };
    Backend() {
        if (is_idaq()) {
            const action_desc_t action = ACTION_DESC_LITERAL_PLUGMOD(width_action, width_title, &width_handler, this, nullptr,
                "Compare immediate widths in the database and during emulation", -1);
            const action_desc_t execution = ACTION_DESC_LITERAL_PLUGMOD(execution_action, execution_title,
                &execution_handler, this, nullptr, "Recorded Mesen flags and registers (* varied, ? unavailable)", -1);
            register_action(execution);
            attach_action_to_menu("View/Open subviews/", execution_action, SETMENU_APP);
            register_action(action);
            attach_action_to_menu("View/Open subviews/", width_action, SETMENU_APP);
            hook_event_listener(HT_IDB, &analysis_listener);
            resume_timer = register_timer(100, check_external_resume, this);
            schedule_width_review(true);
        }
    }
    ~Backend() override {
        if (resume_timer) unregister_timer(resume_timer);
        if (end_review_timer) unregister_timer(end_review_timer);
        if (review_request != -1) cancel_exec_request(review_request);
        if (is_idaq()) {
            if (execution_timer) unregister_timer(execution_timer);
            close_chooser(execution_title);
            unregister_action(execution_action);
            close_chooser(width_title);
            unregister_action(width_action);
        }
        if (width_timer) unregister_timer(width_timer);
        if (stack_request != -1) cancel_exec_request(stack_request);
        if (dbg == &descriptor) dbg = nullptr;
    }
    bool idaapi run(size_t) override { return false; }

    ssize_t idaapi on_event(ssize_t code, va_list va) override {
        using D = debugger_t;
        qstring *error = nullptr;
        try {
            switch (code) {
            case D::ev_rexec: {
                const std::string command = va_arg(va, const char *);
                if (!link.is_open()) return -1;
                // SETREGS NAME=VALUE [NAME=VALUE ...] writes several registers in one
                // call. ida_dbg.set_reg_val() skips a write whose value equals IDA's
                // own cached copy, and that cache can outlive the run that changed the
                // emulator, so drivers that must guarantee the write use this instead.
                if (command.compare(0, 8, "SETREGS ") == 0) {
                    std::istringstream in(command.substr(8));
                    std::string pair;
                    int count = 0;
                    while (in >> pair) {
                        auto eq = pair.find('=');
                        if (eq == std::string::npos || eq == 0 || eq + 1 == pair.size())
                            throw std::runtime_error("Expected NAME=VALUE pairs");
                        unsigned long long value = 0;
                        const char *begin = pair.c_str() + eq + 1;
                        const char *end = pair.c_str() + pair.size();
                        auto parsed = std::from_chars(begin, end, value, 16);
                        if (parsed.ec != std::errc{} || parsed.ptr != end)
                            throw std::runtime_error("Invalid register value");
                        std::ostringstream cmd;
                        cmd << "SETREG " << pair.substr(0, eq) << " " << std::hex << value;
                        link.request(cmd.str());
                        ++count;
                    }
                    return count ? count : -1;
                }
                if (command != "MOVIESTATUS" && command != "MOVIESTOP"
                    && command != "POLLCLEAR" && command != "POLLSTATUS" && command != "WRITEVALUE"
                    && command.compare(0, 11, "SCREENSHOT ") != 0
                    && command.compare(0, 6, "POLLS ") != 0
                    && command.compare(0, 6, "MOVIE ") != 0 && command.compare(0, 6, "INPUT ") != 0) return -1;
                const auto reply = link.request(command);
                // Zero is also the SDK's unhandled-event result.
                if (reply == "playing") return 2;
                if (reply == "queued") return 3;
                if (reply == "expired") return 4;
                if (reply.compare(0, 6, "value ") == 0)
                    return 0x100 + hex_value(reply.data() + 6, reply.data() + reply.size());
                if (reply.empty()) return 1;
                return -1;
            }
            case D::ev_init_debugger:
                (void)va_arg(va, const char*);
                port = va_arg(va, int);
                if (port == 23946 || port == -1) port = 0;
                return port >= 0 && port <= 65535 ? DRC_OK : DRC_FAILED;
            case D::ev_term_debugger: reset(); return DRC_OK;
            case D::ev_get_processes: {
                auto *out = va_arg(va, procinfo_vec_t*);
                error = va_arg(va, qstring*);
                process_info_t p;
                p.pid = 1;
                if (rom.empty()) {
                    Connection probe;
                    probe.open(port);
                    p.name = probe.request("INFO").c_str();
                } else {
                    p.name = rom.c_str();
                }
                out->push_back(p);
                return DRC_OK;
            }
            case D::ev_attach_process: {
                auto pid = va_arg(va, pid_t);
                (void)va_arg(va, int);
                (void)va_arg(va, uint32);
                error = va_arg(va, qstring*);
                if (pid != 1) return DRC_NOPROC;
                begin_session("ATTACH");
                return DRC_OK;
            }
            case D::ev_start_process: {
                const char *path = va_arg(va, const char*);
                (void)va_arg(va, const char*);
                (void)va_arg(va, const char*);
                (void)va_arg(va, uint32);
                const char *input = va_arg(va, const char*);
                (void)va_arg(va, uint32);
                error = va_arg(va, qstring*);
                const char *rom_path = path && *path ? path : input;
                if (!rom_path || !*rom_path) return DRC_NOFILE;
                begin_session(std::string("START ") + rom_path, true);
                return DRC_OK;
            }
            case D::ev_suspended:
                if (link.is_open()) {
                    import_executed_code();
                    if (width_records) {
                        uint64_t record;
                        std::istringstream current(link.request("WIDTH"));
                        if (current >> std::hex >> record)
                            check_operand_width(use_mapping(record & 0xffffff), record);
                    }
                    refresh_widths();
                    if (is_idaq() && !formatted_stack && find_widget("Stack view")) schedule_stack_format();
                }
                return DRC_OK;
            case D::ev_update_call_stack: {
                if (va_arg(va, thid_t) != 1) return DRC_FAILED;
                auto *out = va_arg(va, call_stack_t*);
                std::istringstream rows(link.request("STACK"));
                ea_t call;
                std::string function;
                out->clear();
                while (rows >> std::hex >> call >> function) {
                    ea_t target = function == "-" ? BADADDR :
                        use_mapping(hex_value(function.data(), function.data() + function.size()));
                    out->push_back({use_mapping(call), target, BADADDR, target != BADADDR});
                }
                return DRC_OK;
            }
            case D::ev_thread_suspend:
            case D::ev_thread_continue: {
                if (va_arg(va, thid_t) != 1) return DRC_FAILED;
                error = va_arg(va, qstring*);
                link.request(code == D::ev_thread_suspend ? "PAUSE" : "RUN");
                waiting = true;
                return DRC_OK;
            }
            case D::ev_detach_process:
                error = va_arg(va, qstring*);
                // Closing the client also releases the bridge session if Mesen already exited.
                if (link.is_open()) {
                    try { import_executed_code(); } catch (const std::exception &) {}
                }
                link.close();
                pending = PROCESS_DETACHED;
                return DRC_OK;
            case D::ev_exit_process:
                error = va_arg(va, qstring*);
                try {
                    if (link.is_open()) {
                        link.request("PAUSE");
                        import_executed_code();
                        link.request("STOP");
                        link.close();
                    }
                } catch (const std::exception &) {
                    // A closed transport means the remote session has already ended.
                    std::error_code ec;
                    if (link.is_open() && !std::filesystem::exists(exit_map, ec)) throw;
                }
                pending = PROCESS_EXITED;
                return DRC_OK;
            case D::ev_map_address: {
                auto *mapped = va_arg(va, ea_t*);
                ea_t address = va_arg(va, ea_t);
                *mapped = use_mapping(address);
                return DRC_OK;
            }
            case D::ev_get_debug_event: {
                auto *result = va_arg(va, gdecode_t*);
                auto *e = va_arg(va, debug_event_t*);
                event(result, e, va_arg(va, int));
                return DRC_OK;
            }
            case D::ev_get_debapp_attrs: {
                auto *attrs = va_arg(va, debapp_attrs_t*);
                attrs->addrsize = 4;
                attrs->platform.clear();
                return DRC_OK;
            }
            case D::ev_request_pause:
                error = va_arg(va, qstring*);
                link.request("PAUSE");
                return DRC_OK;
            case D::ev_set_resume_mode:
                (void)va_arg(va, thid_t);
                mode = static_cast<resume_mode_t>(va_arg(va, int));
                return mode <= RESMOD_OUT ? DRC_OK : DRC_FAILED;
            case D::ev_resume: {
                auto *e = va_arg(va, const debug_event_t*);
                error = va_arg(va, qstring*);
                if (e->eid() == PROCESS_STARTED && pending == PROCESS_ATTACHED) return DRC_OK;
                if (e->eid() == PROCESS_EXITED || e->eid() == PROCESS_DETACHED) return DRC_OK;
                const char *commands[] = {"RUN", "IN", "OVER", "OUT"};
                if (mode < RESMOD_NONE || mode > RESMOD_OUT) return DRC_FAILED;
                if (external_resume) {
                    external_resume = false;
                    waiting = true;
                    stepping = false;
                    mode = RESMOD_NONE;
                    return DRC_OK;
                }
                link.request(commands[mode]);
                stepping = mode != RESMOD_NONE;
                if (stepping) {
                    // Pick up short steps before yielding back to IDA's UI polling timer.
                    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(15);
                    do {
                        auto state = link.request("STATE");
                        if (state != "RUN") { ready_stop = std::move(state); break; }
                        std::this_thread::sleep_for(std::chrono::milliseconds(1));
                    } while (std::chrono::steady_clock::now() < deadline);
                }
                waiting = true;
                mode = RESMOD_NONE;
                return DRC_OK;
            }
            case D::ev_read_registers: {
                (void)va_arg(va, thid_t);
                int mask = va_arg(va, int);
                auto *values = va_arg(va, regval_t*);
                error = va_arg(va, qstring*);
                if (mask & 1) {
                    std::istringstream in(link.request("REGS"));
                    for (auto i : {PC, SP, A, X, Y, DIRECT_PAGE, DB, P, E}) {
                        unsigned value;
                        if (!(in >> std::hex >> value)) return DRC_FAILED;
                        values[i].set_int(value);
                    }
                    // Use the stopped instruction address, including at a mid-instruction watchpoint.
                    stopped_bus_pc = values[PC].ival;
                    values[PBR].set_int(stopped_bus_pc >> 16);
                    values[PC].set_int(use_mapping(stopped_bus_pc));
                    values[SP].set_int(use_mapping(values[SP].ival));
                    ea_t data_bank = values[DB].ival << 16;
                    values[A_ADDR].set_int(use_mapping(data_bank | values[A].ival));
                    values[X_ADDR].set_int(use_mapping(data_bank | values[X].ival));
                    values[Y_ADDR].set_int(use_mapping(data_bank | values[Y].ival));
                    values[D_ADDR].set_int(use_mapping(values[DIRECT_PAGE].ival));
                }
                for (int group : {2, 4}) {
                    if (!(mask & group)) continue;
                    std::istringstream in(link.request(group == 2 ? "PPU" : "DMA"));
                    for (int i = cpu_register_count; i < register_count; ++i) {
                        if (registers[i].register_class_mask != group) continue;
                        unsigned value;
                        if (!(in >> std::hex >> value)) return DRC_FAILED;
                        values[i].set_int(value);
                    }
                }
                return DRC_OK;
            }
            case D::ev_write_register: {
                (void)va_arg(va, thid_t);
                int index = va_arg(va, int);
                auto *value = va_arg(va, const regval_t*);
                error = va_arg(va, qstring*);
                if (index < 0 || index >= register_count || value->rvtype != RVT_INT) return DRC_FAILED;
                std::ostringstream cmd;
                if (registers[index].flags & REGISTER_READONLY) return DRC_FAILED;
                auto number = value->ival;
                if (index == SP && number > 0xffff) {
                    // SP always addresses bank zero, including when its mirror is displayed.
                    auto offset = number & 0xffff;
                    if (use_mapping(offset) != number) {
                        if (error) *error = "SP must be a bank-zero offset or its mapped IDA address.";
                        return DRC_FAILED;
                    }
                    number = offset;
                }
                cmd << (index < cpu_register_count ? "SETREG " : "SETPPU ") << registers[index].name << " " << std::hex << number;
                link.request(cmd.str());
                invalidate_dbg_state(DBGINV_REGS);
                return DRC_OK;
            }
            case D::ev_get_memory_info:
                if (layout.empty()) return DRC_IDBSEG;
                *va_arg(va, meminfo_vec_t*) = layout;
                return DRC_OK;
            case D::ev_read_memory: {
                auto *count = va_arg(va, size_t*);
                ea_t ea = va_arg(va, ea_t);
                auto *out = static_cast<uint8_t*>(va_arg(va, void*));
                size_t size = va_arg(va, size_t);
                error = va_arg(va, qstring*);
                *count = 0;
                if (limit(ea) == ea) return DRC_FAILED;
                size = std::min<size_t>(size, limit(ea) - ea);
                while (*count < size) {
                    size_t n = std::min<size_t>(4096, size - *count);
                    std::ostringstream cmd;
                    cmd << "READ " << std::hex << ea + *count << " " << n;
                    auto data = link.request(cmd.str());
                    if (data.size() != n * 2) return DRC_FAILED;
                    for (size_t i = 0; i < n; ++i)
                        out[*count + i] = uint8_t(hex_value(data.data()+2*i, data.data()+2*i+2));
                    *count += n;
                }
                return DRC_OK;
            }
            case D::ev_write_memory: {
                auto *count = va_arg(va, size_t*);
                ea_t ea = va_arg(va, ea_t);
                auto *data = static_cast<const uint8_t*>(va_arg(va, const void*));
                size_t size = va_arg(va, size_t);
                error = va_arg(va, qstring*);
                *count = 0;
                if (size > limit(ea) - ea) return DRC_FAILED;
                constexpr char digits[] = "0123456789ABCDEF";
                while (*count < size) {
                    size_t n = std::min<size_t>(4096, size - *count);
                    std::ostringstream cmd;
                    cmd << "WRITE " << std::hex << ea + *count << " ";
                    for (size_t i = 0; i < n; ++i) {
                        auto byte = data[*count + i];
                        cmd << digits[byte >> 4] << digits[byte & 15];
                    }
                    link.request(cmd.str());
                    *count += n;
                }
                invalidate_dbg_state(DBGINV_MEMORY);
                return DRC_OK;
            }
            case D::ev_check_bpt: {
                auto *status = va_arg(va, int*);
                auto type = static_cast<bpttype_t>(va_arg(va, int));
                ea_t ea = va_arg(va, ea_t);
                *status = check_breakpoint(type, ea, va_arg(va, int));
                return DRC_OK;
            }
            case D::ev_update_bpts: {
                auto *count = va_arg(va, int*);
                auto *entries = va_arg(va, update_bpt_info_t*);
                int add = va_arg(va, int), del = va_arg(va, int);
                error = va_arg(va, qstring*);
                *count = 0;
                for (int i = 0; i < add + del; ++i) {
                    auto &b = entries[i];
                    if (b.code == BPT_SKIP) continue;
                    b.code = check_breakpoint(b.type, b.ea, b.size);
                    if (b.code != BPT_OK) continue;
                    std::ostringstream cmd;
                    cmd << std::hex;
                    if (i >= add) cmd << "DEL " << b.ea;
                    else if (b.type == BPT_EXEC) cmd << (use_mapping(b.ea) == b.ea ? "ADDMAPPED " : "ADD ") << b.ea;
                    else cmd << "WATCH " << b.ea << " " << b.size << " "
                             << (b.type == BPT_RDWR ? "RW" : b.type == BPT_READ ? "R" : "W");
                    link.request(cmd.str());
                    ++*count;
                }
                return DRC_OK;
            }
            default: return DRC_NONE;
            }
        } catch (const std::exception &ex) {
            if (error) *error = ex.what();
            return DRC_FAILED;
        }
    }
};

plugmod_t *idaapi init() {
    if (PH.id != PLFM_65C816) return nullptr;
    auto *backend = new Backend;
    backend->hook_event_listener(HT_IDD, backend);
    backend->hook_event_listener(HT_UI, &backend->stack_listener);
    backend->hook_event_listener(HT_IDP, &backend->operands);
    dbg = &backend->descriptor;
    return backend;
}
}

plugin_t PLUGIN = {
    IDP_INTERFACE_VERSION, PLUGIN_MULTI | PLUGIN_HIDE | PLUGIN_DBG, init, nullptr, nullptr,
    "Attach to the MesenCE SNES CPU", "", "MesenCE SNES debugger", ""
};







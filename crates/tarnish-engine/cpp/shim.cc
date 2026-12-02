// Tarnish engine shim: a small C API over Ghidra's decompiler library.
//
// Instead of Ghidra's Java <-> decompiler pipe protocol, Tarnish hands the
// engine the program's memory directly (as sections) plus whatever symbols the
// Rust side recovered, and asks for C output one function at a time.

#include "libdecomp.hh"
#include "loadimage.hh"
#include "sleigh_arch.hh"

#include <algorithm>
#include <map>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

using namespace tarnish;

namespace {

struct Section {
  uint8 addr;
  std::vector<uint1> data;
  bool readonly;
};

// Memory image built by the Rust loader (PE / ELF sections already mapped to
// their virtual addresses).
class TarnishLoadImage : public LoadImage {
public:
  std::vector<Section> sections;
  AddrSpace *space = nullptr;

  TarnishLoadImage(void) : LoadImage("tarnish") {}

  void loadFill(uint1 *ptr, int4 size, const Address &addr) override {
    uint8 start = addr.getOffset();
    int4 done = 0;
    while (done < size) {
      uint8 cur = start + done;
      const Section *hit = nullptr;
      for (const Section &s : sections) {
        if (cur >= s.addr && cur < s.addr + s.data.size()) {
          hit = &s;
          break;
        }
      }
      if (hit == nullptr) {
        std::ostringstream msg;
        msg << "no bytes mapped at 0x" << std::hex << cur;
        throw DataUnavailError(msg.str());
      }
      uint8 avail = hit->addr + hit->data.size() - cur;
      int4 n = (int4)std::min<uint8>(avail, (uint8)(size - done));
      std::memcpy(ptr + done, hit->data.data() + (cur - hit->addr), n);
      done += n;
    }
  }

  void getReadonly(RangeList &list) const override {
    if (space == nullptr) return;
    for (const Section &s : sections)
      if (s.readonly && !s.data.empty())
        list.insertRange(space, s.addr, s.addr + s.data.size() - 1);
  }

  string getArchType(void) const override { return "tarnish"; }
  void adjustVma(long) override {}
};

class TarnishArchitecture : public SleighArchitecture {
  TarnishLoadImage *pending;  // handed to Architecture (which owns it) in buildLoader

  void buildLoader(DocumentStorage &store) override {
    collectSpecFiles(*errorstream);
    loader = pending;
    pending = nullptr;
  }
  void resolveArchitecture(void) override {
    archid = getTarget();
    SleighArchitecture::resolveArchitecture();
  }
  void postSpecFile(void) override {
    Architecture::postSpecFile();
    ((TarnishLoadImage *)loader)->space = getDefaultCodeSpace();
  }
  // Rust spellings for the primitive types instead of Ghidra's int4/uint8/xunknown8.
  void buildCoreTypes(DocumentStorage &store) override {
    types->setCoreType("void", 1, TYPE_VOID, false);
    types->setCoreType("bool", 1, TYPE_BOOL, false);
    types->setCoreType("u8", 1, TYPE_UINT, false);
    types->setCoreType("u16", 2, TYPE_UINT, false);
    types->setCoreType("u32", 4, TYPE_UINT, false);
    types->setCoreType("u64", 8, TYPE_UINT, false);
    types->setCoreType("i8", 1, TYPE_INT, false);
    types->setCoreType("i16", 2, TYPE_INT, false);
    types->setCoreType("i32", 4, TYPE_INT, false);
    types->setCoreType("i64", 8, TYPE_INT, false);
    types->setCoreType("f32", 4, TYPE_FLOAT, false);
    types->setCoreType("f64", 8, TYPE_FLOAT, false);
    types->setCoreType("f80", 10, TYPE_FLOAT, false);
    types->setCoreType("f128", 16, TYPE_FLOAT, false);
    types->setCoreType("undef1", 1, TYPE_UNKNOWN, false);
    types->setCoreType("undef2", 2, TYPE_UNKNOWN, false);
    types->setCoreType("undef4", 4, TYPE_UNKNOWN, false);
    types->setCoreType("undef8", 8, TYPE_UNKNOWN, false);
    types->setCoreType("code", 1, TYPE_CODE, false);
    types->setCoreType("c_char", 1, TYPE_INT, true);
    types->setCoreType("u16char", 2, TYPE_INT, true);
    types->setCoreType("char", 4, TYPE_INT, true);  // Rust's char is a 4-byte scalar
    types->cacheCoreTypes();
  }

public:
  TarnishArchitecture(TarnishLoadImage *img, const string &target, ostream *errs)
      : SleighArchitecture("tarnish-image", target, errs), pending(img) {}
  ~TarnishArchitecture(void) override { delete pending; }
};

struct Ctx {
  TarnishLoadImage *image = new TarnishLoadImage();  // owned until init hands it over
  TarnishArchitecture *arch = nullptr;
  std::vector<std::pair<uint8, std::string>> symbols;
  struct DataSym {
    uint8 addr;
    std::string name;
    int4 size;
  };
  std::vector<DataSym> data_symbols;
  std::ostringstream errs;
};

char *dup_string(const std::string &s) {
  char *out = (char *)std::malloc(s.size() + 1);
  std::memcpy(out, s.c_str(), s.size() + 1);
  return out;
}

bool g_library_started = false;

// Known function extents (start -> end), from unwind data or symbols.
std::map<uint8, uint8> g_function_ends;

bool jump_target_ok(uintb func, uintb target) {
  auto it = g_function_ends.find(func);
  if (it == g_function_ends.end()) return true;
  return target >= func && target < it->second;
}
std::vector<std::string> g_spec_dirs;

}  // namespace

extern "C" {

void *tarnish_create(void) {
  g_function_ends.clear();  // one program at a time
  return new Ctx();
}

void tarnish_destroy(void *p) {
  Ctx *ctx = (Ctx *)p;
  if (ctx == nullptr) return;
  if (ctx->arch != nullptr)
    delete ctx->arch;
  else
    delete ctx->image;
  delete ctx;
}

void tarnish_add_section(void *p, uint64_t addr, const uint8_t *data, size_t len, int readonly) {
  Ctx *ctx = (Ctx *)p;
  // After init the architecture owns the image; a section added then (a
  // patch's code cave) goes straight into it.
  TarnishLoadImage *img = ctx->arch != nullptr ? (TarnishLoadImage *)ctx->arch->loader : ctx->image;
  if (img == nullptr) return;
  Section s;
  s.addr = addr;
  s.data.assign(data, data + len);
  s.readonly = readonly != 0;
  img->sections.push_back(std::move(s));
}

// Records where a function ends, so jump tables read past their real end
// (targets outside the function) are cut short instead of derailing flow.
void tarnish_set_function_end(void *p, uint64_t start, uint64_t end) {
  (void)p;
  if (end > start) g_function_ends[start] = end;
  tarnish_jump_target_ok = jump_target_ok;
}

// Overwrites mapped bytes in place (binary patching), before or after init.
// Returns how many bytes were written; bytes outside every section are skipped.
size_t tarnish_write_bytes(void *p, uint64_t addr, const uint8_t *data, size_t len) {
  Ctx *ctx = (Ctx *)p;
  // After init the architecture owns the image (ctx->image is cleared).
  TarnishLoadImage *img = ctx->arch != nullptr ? (TarnishLoadImage *)ctx->arch->loader : ctx->image;
  if (img == nullptr) return 0;
  size_t written = 0;
  for (size_t i = 0; i < len; ++i) {
    uint8 a = addr + i;
    for (Section &s : img->sections) {
      if (a >= s.addr && a < s.addr + s.data.size()) {
        s.data[a - s.addr] = data[i];
        ++written;
        break;
      }
    }
  }
  // Instructions parsed before the change would otherwise be reused.
  if (ctx->arch != nullptr && written > 0) {
    Sleigh *sl = const_cast<Sleigh *>(dynamic_cast<const Sleigh *>(ctx->arch->translate));
    if (sl != nullptr) sl->flushInstructions();
  }
  return written;
}

void tarnish_add_symbol(void *p, uint64_t addr, const char *name) {
  Ctx *ctx = (Ctx *)p;
  ctx->symbols.emplace_back(addr, name);
}

// Names a global variable (size in bytes), so reads of it print by name
// instead of as uRam00014018a680.
void tarnish_add_data_symbol(void *p, uint64_t addr, const char *name, uint32_t size) {
  Ctx *ctx = (Ctx *)p;
  ctx->data_symbols.push_back({addr, name, (int4)size});
}

// target is a Ghidra language id plus compiler, e.g. "x86:LE:64:default:windows".
// Returns 0 on success; on failure *err gets a message (free with tarnish_free_string).
int tarnish_init(void *p, const char *spec_dir, const char *target, char **err) {
  Ctx *ctx = (Ctx *)p;
  *err = nullptr;
  try {
    if (!g_library_started) {
      startDecompilerLibrary(std::vector<std::string>());
      g_library_started = true;
    }
    std::string dir(spec_dir);
    if (std::find(g_spec_dirs.begin(), g_spec_dirs.end(), dir) == g_spec_dirs.end()) {
      SleighArchitecture::specpaths.addDir2Path(dir);
      g_spec_dirs.push_back(dir);
    }

    TarnishLoadImage *img = ctx->image;
    ctx->arch = new TarnishArchitecture(img, target, &ctx->errs);
    ctx->image = nullptr;

    DocumentStorage store;
    ctx->arch->init(store);
    // Treat bytes in read-only sections as constants (Ghidra's UI turns this
    // on too); otherwise literals like 3.14159 print as fRam0001400...
    ctx->arch->readonlypropagate = true;

    Scope *global = ctx->arch->symboltab->getGlobalScope();
    AddrSpace *code = ctx->arch->getDefaultCodeSpace();
    for (auto &sym : ctx->symbols) {
      Address a(code, sym.first);
      if (global->findFunction(a) == nullptr) global->addFunction(a, sym.second);
    }
    ctx->symbols.clear();
    AddrSpace *data = ctx->arch->getDefaultDataSpace();
    for (auto &d : ctx->data_symbols) {
      Address a(data, d.addr);
      int4 sz = d.size;
      Datatype *t = (sz == 1 || sz == 2 || sz == 4 || sz == 8)
                        ? ctx->arch->types->getBase(sz, TYPE_UNKNOWN)
                        : ctx->arch->types->getTypeArray(sz, ctx->arch->types->getBase(1, TYPE_UNKNOWN));
      try {
        global->addSymbol(d.name, t, a, Address());
      } catch (LowlevelError &) {
        // overlapping or otherwise unplaceable: leave it unnamed
      }
    }
    ctx->data_symbols.clear();
    return 0;
  } catch (LowlevelError &e) {
    *err = dup_string(e.explain + "\n" + ctx->errs.str());
  } catch (std::exception &e) {
    *err = dup_string(std::string(e.what()) + "\n" + ctx->errs.str());
  } catch (...) {
    *err = dup_string("unknown error in decompiler init\n" + ctx->errs.str());
  }
  return 1;
}

static Funcdata *function_at(Architecture *arch, uint8 addr) {
  Address entry(arch->getDefaultCodeSpace(), addr);
  Scope *global = arch->symboltab->getGlobalScope();
  Funcdata *fd = global->findFunction(entry);
  if (fd == nullptr) {
    std::string name;
    arch->nameFunction(entry, name);
    fd = global->addFunction(entry, name)->getFunction();
  }
  return fd;
}

// Defines data types from Ghidra's own XML type format:
//   <types> <type name=.. metatype="struct|union|enum_uint|.." size=..> ... </type> ... </types>
// Types are defined in order, so later ones can refer to earlier ones by
// <typeref name=".."/>. Returns 0 or sets *err.
int tarnish_define_types(void *p, const char *xml, char **err) {
  Ctx *ctx = (Ctx *)p;
  *err = nullptr;
  if (ctx->arch == nullptr) {
    *err = dup_string("engine not initialized");
    return 1;
  }
  try {
    DocumentStorage store;
    std::istringstream in(xml);
    Document *doc = store.parseDocument(in);
    for (const Element *el : doc->getRoot()->getChildren()) {
      XmlDecode dec(ctx->arch, el);
      ctx->arch->types->decodeType(dec);
    }
    return 0;
  } catch (LowlevelError &e) {
    *err = dup_string(e.explain);
  } catch (std::exception &e) {
    *err = dup_string(e.what());
  }
  return 1;
}

// Builds storage for a value from "regs" ("EDX,EAX": most significant first)
// or "stack" (a byte offset into the incoming stack frame).
static Address storage_for(Architecture *arch, const Element *el, int4 size) {
  std::string regs, stack;
  for (int4 i = 0; i < el->getNumAttributes(); ++i) {
    if (el->getAttributeName(i) == "regs") regs = el->getAttributeValue(i);
    if (el->getAttributeName(i) == "stack") stack = el->getAttributeValue(i);
  }
  if (!stack.empty()) {
    AddrSpace *spc = arch->getStackSpace();
    return Address(spc, std::stoull(stack, nullptr, 0));
  }
  std::vector<VarnodeData> pieces;
  std::stringstream list(regs);
  std::string reg;
  int4 total = 0;
  while (std::getline(list, reg, ',')) {
    // "stack:OFFSET:SIZE" is a piece in the incoming stack frame, for a
    // value split between the last argument register and the stack.
    if (reg.rfind("stack:", 0) == 0) {
      size_t colon = reg.find(':', 6);
      if (colon == std::string::npos) throw LowlevelError("bad stack piece " + reg);
      VarnodeData vd;
      vd.space = arch->getStackSpace();
      vd.offset = std::stoull(reg.substr(6, colon - 6), nullptr, 0);
      vd.size = (uint4)std::stoul(reg.substr(colon + 1), nullptr, 0);
      pieces.push_back(vd);
    } else {
      pieces.push_back(arch->translate->getRegister(reg));
    }
    total += pieces.back().size;
  }
  if (pieces.empty()) throw LowlevelError("no storage given");
  if (total != size)
    throw LowlevelError("registers " + regs + " hold " + std::to_string(total) + " bytes, type needs " +
                        std::to_string(size));
  if (pieces.size() == 1) return pieces[0].getAddr();
  ParameterPieces tmp;
  tmp.assignAddressFromPieces(pieces, true, arch);
  return tmp.addr;
}

// The first child element of el is a type (<typeref> or inline <type>).
static Datatype *type_of(Architecture *arch, const Element *el) {
  const List &kids = el->getChildren();
  if (kids.empty()) throw LowlevelError("<" + el->getName() + "> has no type");
  XmlDecode dec(arch, kids.front());
  return arch->types->decodeType(dec);
}

}  // extern "C"

// FuncProto keeps its parameter store private and only exposes "assign
// storage from the calling convention model", which can't express Rust's ABI
// (scalar pairs split over two registers). This is the standard
// explicit-instantiation idiom for reaching a private member without
// modifying Ghidra's headers.
namespace {
template <typename Tag, typename Tag::type M>
struct Rob {
  friend typename Tag::type get(Tag) { return M; }
};
struct FuncProtoStore {
  typedef ProtoStore *FuncProto::*type;
  friend type get(FuncProtoStore);
};
template struct Rob<FuncProtoStore, &FuncProto::store>;
}  // namespace

extern "C" {

// Locks a function's signature with exact storage:
//   <sig>
//     <ret regs="EDX,EAX"> TYPE </ret>              (or indirect="true": hidden sret pointer in RCX, returned in RAX)
//     <param name="v" regs="RDX,RCX"> TYPE </param> (or stack="0x28")
//   </sig>
// TYPE is <typeref name=".."/> or an inline <type ...>.
int tarnish_set_signature(void *p, uint64_t addr, const char *xml, char **err) {
  Ctx *ctx = (Ctx *)p;
  *err = nullptr;
  if (ctx->arch == nullptr) {
    *err = dup_string("engine not initialized");
    return 1;
  }
  Architecture *arch = ctx->arch;
  try {
    DocumentStorage docs;
    std::istringstream in(xml);
    const Element *root = docs.parseDocument(in)->getRoot();

    Funcdata *fd = function_at(arch, addr);
    FuncProto &proto = fd->getFuncProto();
    ProtoStore *store = proto.*get(FuncProtoStore());

    // inputs="infer": lock only the return value and let the engine work out
    // the parameters (used when the declared ones don't match the code).
    bool infer_inputs = false;
    bool noreturn = false;
    for (int4 i = 0; i < root->getNumAttributes(); ++i) {
      if (root->getAttributeName(i) == "inputs" && root->getAttributeValue(i) == "infer") infer_inputs = true;
      if (root->getAttributeName(i) == "noreturn" && root->getAttributeValue(i) == "true") noreturn = true;
    }
    // <sig noreturn="true"/>: only mark the function as never returning (Go's
    // panics and its stack-growth stub), leaving everything else inferred.
    if (noreturn) proto.setNoReturn(true);
    if (noreturn && root->getChildren().empty()) return 0;

    store->clearAllInputs();
    proto.setInputLock(false);
    int4 slot = 0;
    bool ret_set = false;
    for (const Element *el : root->getChildren()) {
      if (infer_inputs && el->getName() == "param") continue;
      if (el->getName() == "ret") {
        Datatype *dt = type_of(arch, el);
        ParameterPieces out;
        out.flags = ParameterPieces::typelock;
        bool indirect = false;
        for (int4 i = 0; i < el->getNumAttributes(); ++i)
          if (el->getAttributeName(i) == "indirect" && el->getAttributeValue(i) == "true") indirect = true;
        if (indirect && infer_inputs) {
          continue;  // the hidden pointer is an input; leave the whole thing to inference
        } else if (indirect) {
          // Caller passes a pointer to the return slot in RCX; it comes back in RAX.
          Datatype *ptr = arch->types->getTypePointer(8, dt, arch->getDefaultDataSpace()->getWordSize());
          ParameterPieces hidden;
          hidden.addr = arch->translate->getRegister("RCX").getAddr();
          hidden.type = ptr;
          hidden.flags = ParameterPieces::typelock | ParameterPieces::hiddenretparm;
          store->setInput(slot++, "__ret", hidden);
          out.addr = arch->translate->getRegister("RAX").getAddr();
          out.type = ptr;
        } else if (dt->getMetatype() == TYPE_VOID) {
          out.addr = Address();
          out.type = dt;
        } else {
          out.addr = storage_for(arch, el, dt->getSize());
          out.type = dt;
        }
        proto.setOutput(out);
        ret_set = true;
      } else if (el->getName() == "param") {
        Datatype *dt = type_of(arch, el);
        ParameterPieces in;
        in.type = dt;
        in.flags = ParameterPieces::typelock;
        in.addr = storage_for(arch, el, dt->getSize());
        std::string name;
        for (int4 i = 0; i < el->getNumAttributes(); ++i)
          if (el->getAttributeName(i) == "name") name = el->getAttributeValue(i);
        store->setInput(slot++, name, in);
      }
    }
    if (ret_set) proto.setOutputLock(true);
    if (!infer_inputs) proto.setInputLock(true);
    proto.setModelLock(true);
    return 0;
  } catch (LowlevelError &e) {
    *err = dup_string(e.explain);
  } catch (std::exception &e) {
    *err = dup_string(e.what());
  }
  return 1;
}

// Gives one call instruction inside a function its own prototype, in the same
// <sig> format as tarnish_set_signature (ret and params with exact storage).
// For indirect calls whose target the code can't name, such as Go's interface
// method calls through an itab. Takes effect the next time func_addr is
// decompiled; the override survives re-analysis.
int tarnish_set_call_signature(void *p, uint64_t func_addr, uint64_t call_addr, const char *xml, char **err) {
  Ctx *ctx = (Ctx *)p;
  *err = nullptr;
  if (ctx->arch == nullptr) {
    *err = dup_string("engine not initialized");
    return 1;
  }
  Architecture *arch = ctx->arch;
  try {
    DocumentStorage docs;
    std::istringstream in(xml);
    const Element *root = docs.parseDocument(in)->getRoot();
    Funcdata *fd = function_at(arch, func_addr);
    FuncProto *proto = new FuncProto();
    proto->setInternal(arch->defaultfp, arch->types->getTypeVoid());
    ProtoStore *store = (*proto).*get(FuncProtoStore());
    int4 slot = 0;
    bool ret_set = false;
    for (const Element *el : root->getChildren()) {
      Datatype *dt = type_of(arch, el);
      if (el->getName() == "ret") {
        ParameterPieces out;
        out.flags = ParameterPieces::typelock;
        out.type = dt;
        out.addr = dt->getMetatype() == TYPE_VOID ? Address() : storage_for(arch, el, dt->getSize());
        proto->setOutput(out);
        ret_set = true;
      } else if (el->getName() == "param") {
        ParameterPieces pin;
        pin.type = dt;
        pin.flags = ParameterPieces::typelock;
        pin.addr = storage_for(arch, el, dt->getSize());
        std::string name;
        for (int4 i = 0; i < el->getNumAttributes(); ++i)
          if (el->getAttributeName(i) == "name") name = el->getAttributeValue(i);
        store->setInput(slot++, name, pin);
      }
    }
    if (ret_set) proto->setOutputLock(true);
    proto->setInputLock(true);
    proto->setModelLock(true);
    fd->getOverride().insertProtoOverride(Address(arch->getDefaultCodeSpace(), call_addr), proto);
    return 0;
  } catch (LowlevelError &e) {
    *err = dup_string(e.explain);
  } catch (std::exception &e) {
    *err = dup_string(e.what());
  }
  return 1;
}

// Decompiles the function at addr. Returns 0 and C source in *out, or nonzero
// with an error message in *out. Free *out with tarnish_free_string.
int tarnish_decompile(void *p, uint64_t addr, char **out) {
  Ctx *ctx = (Ctx *)p;
  *out = nullptr;
  if (ctx->arch == nullptr) {
    *out = dup_string("engine not initialized");
    return 1;
  }
  Architecture *arch = ctx->arch;
  try {
    AddrSpace *code = arch->getDefaultCodeSpace();
    Funcdata *fd = function_at(arch, addr);

    arch->clearAnalysis(fd);  // start clean so repeat requests work
    fd->followFlow(Address(code, 0), Address(code, code->getHighest()));
    if (fd->hasNoCode()) {
      *out = dup_string("no code at that address");
      return 1;
    }

    Action *act = arch->allacts.getCurrent();
    act->reset(*fd);
    int4 res = act->perform(*fd);

    std::ostringstream c;
    if (res < 0) c << "/* tarnish: decompilation stopped early */\n";
    arch->print->setOutputStream(&c);
    arch->print->docFunction(fd);
    arch->print->setOutputStream(nullptr);
    *out = dup_string(c.str());
    return 0;
  } catch (LowlevelError &e) {
    *out = dup_string(e.explain);
  } catch (std::exception &e) {
    *out = dup_string(e.what());
  } catch (...) {
    *out = dup_string("unknown error while decompiling");
  }
  return 1;
}

void tarnish_free_string(char *s) { std::free(s); }

}  // extern "C"

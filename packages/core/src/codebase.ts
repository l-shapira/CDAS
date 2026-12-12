import { closeSync, lstatSync, openSync, readSync } from "node:fs";
import { join } from "node:path";
import { enforceLimit, type LimitName, type Limits } from "./limits.js";

/**
 * HARD RULE: the per-file size limit (maxFileBytes) protects CDAS from reading oversized SOURCE CODE of the codebase under review.
 * It never applies to libraries, packages, models, add-ons, data files or anything else a build or test needs; those can be any size.
 * Every check of maxFileBytes must go through enforceCodebaseFileLimit so the rule is stated in one place.
 */

/* Previous narrow source-size list retained per user instruction:
const CODEBASE_EXTENSIONS: ReadonlySet<string> = new Set([
  ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte",
  ".py", ".pyi", ".pyw", ".cs", ".csx", ".fs", ".vb", ".razor", ".cshtml", ".xaml",
  ".c", ".cpp", ".cc", ".cxx", ".c++", ".h", ".hpp", ".hxx", ".hh", ".h++",
  ".java", ".kt", ".kts", ".scala", ".go", ".rs", ".rb", ".php", ".swift",
  ".sh", ".bash", ".ps1", ".psm1", ".bat", ".cmd", ".sql",
  ".html", ".htm", ".css", ".scss", ".less",
  ".csproj", ".vbproj", ".fsproj", ".props", ".targets", ".sln", ".cmake", ".gradle",
]);
*/
// Accepted source, build, project, and configuration formats for reviewed codebases.
// Compound suffixes are matched separately because last-extension matching would miss them.
const CODEBASE_EXTENSIONS: ReadonlySet<string> = new Set((`
.aj .java .jsp .jspx .tag .tagx .jsh .kt .kts .groovy .gvy .gy .gsh .scala .sc .clj .cljs .cljc .sbt
.js .mjs .cjs .jsx .ts .mts .cts .tsx .d.ts .d.mts .d.cts .md .mdx .coffee .litcoffee .vue .svelte .astro .ejs .pug .jade .hbs .handlebars .mustache .njk .nunjucks .liquid .eta .html .htm .css .scss .sass .less .styl .pcss .postcss .graphql .gql .wat .wast
.c .C .h .H .cc .hh .cpp .cp .hpp .hxx .cxx .c++ .h++ .inl .ipp .tpp .txx .inc .ixx .cppm .cxxm .ccm .mpp .cu .cuh .hip .m .mm .metal .s .S .asm .nasm .y .yy .ypp .l .ll .lex .def .idl .odl .rc .rc2
.cs .csx .razor .cshtml .vb .vbhtml .fs .fsi .fsx .xaml .resx .csproj .vbproj .fsproj .sln .slnx .slnf .props .targets .proj .projitems .nuspec .settings .runsettings .ruleset .editorconfig .globalconfig .tt .t4 .xoml .edmx .dbml .skin .sitemap .browser .http .rest .designer.cs .razor.cs .razor.js .razor.css .cshtml.cs .aspx .ascx .master .ashx .asmx .asax .svc .aspx.cs .aspx.vb .ascx.cs .ascx.vb .master.cs .ashx.cs .asmx.cs .svc.cs
.py .pyw .pyi .pyx .pxd .pxi .ipynb .pyz .pyzw .jinja .jinja2 .j2 .feature .robot .spec
.go .rs .php .swift .sh .bash .ps1 .psm1 .ps1xml .pssc .psrc .bat .cmd .wsf .wsh .hta .vbs .vbe .jse .reg .inf .iss .nsi .nsh .au3 .ahk .ksh .csh .tcsh .awk .sed .expect .exp .tcl .lua .pl .pm .rb .service .socket .timer .target .mount .path .network .netdev .link .rules .swap .automount .slice .scope .preset .list .sources .sysctl .pam .desktop
.cmake .mk .mak .am .in .ac .bzl .star .bazel .bazelrc .buckconfig .ninja .gyp .gypi .vcxproj .vcproj .filters .wxs .wxi .wxl .nix .rake .wixproj .xproj .sqlproj
.tf .tfvars .tf.json .tfvars.json .hcl .pkr.hcl .pkr.json .pkrvars.hcl .pkrvars.json .bicep .bicepparam .tpl .gotmpl .nix
.sql .psql .pgsql .plsql .pks .pkb .prc .fnc .trg .ddl .hql .jpql .cypher .sparql .prisma .proto .thrift .avdl .avsc .wsdl .wadl .raml .xsd .rng .rnc .dtd .rego .cedar .polar .policy .acl .te .cil
.json .jsonc .json5 .yaml .yml .toml .ini .cfg .conf .cnf .cf .rc .prefs .pref .options .opts .properties .config .lock .xml .env .pem .crt .plist .entitlements .xcconfig .xcsettings .pbxproj .xcproj .xcworkspacedata .xcscheme .xctestplan .applescript .scpt .command
.dockerignore .containerignore .helmignore .terraformrc .tfbackend .htaccess .htpasswd .htgroup .user.ini .webmanifest .admx .adml .pol .mof .mfl .wprp .pubxml .pubxml.user .wpp.targets .vsprops .rules
` .trim().split(/\s+/)));
const CODEBASE_COMPOUND_SUFFIXES: ReadonlySet<string> = new Set([
  ".tfvars.json", ".tf.json", ".pkrvars.hcl", ".pkrvars.json", ".pkr.hcl", ".pkr.json", ".properties.local", ".conf.local", ".config.local",
  ".razor.cs", ".razor.js", ".razor.css", ".cshtml.cs", ".aspx.cs", ".aspx.vb", ".ascx.cs", ".ascx.vb", ".master.cs", ".ashx.cs", ".asmx.cs", ".svc.cs", ".designer.cs", ".pubxml.user", ".wpp.targets",
]);
const CODEBASE_NAMES: ReadonlySet<string> = new Set((`
dockerfile dockerfile.* *.dockerfile containerfile containerfile.* makefile gnumakefile cmakelists.txt
.gitignore .gitmodules
build build.bazel module.bazel repo.bazel workspace workspace.bazel justfile taskfile
gradlew gradlew.bat mvnw mvnw.cmd build.sbt plugins.sbt
cmakepresets.json cmakeuserpresets.json vcpkg.json conanfile.py conanfile.txt configure build.ninja
directory.build.rsp global.asax.cs _viewimports.cshtml _viewstart.cshtml _imports.razor
noxfile.py fabfile.py tasks.py manage.py env.py alembic.ini constraints.txt requirements.txt requirements-*.txt requirements.md pipfile
meson.build meson_options.txt meson.options sconstruct sconscript go.mod go.sum
vagrantfile earthfile procfile rakefile gemfile brewfile fastfile appfile matchfile scanfile
pulumi.yaml pulumi.*.yaml chart.yaml values.yaml kustomization.yaml _helpers.tpl serverless.yml serverless.yaml serverless.ts template.yaml samconfig.toml ansible.cfg flake.nix
nginx.conf httpd.conf apache2.conf php.ini my.cnf my.ini redis.conf postgresql.conf pg_hba.conf pg_ident.conf supervisord.conf gunicorn.conf.py uwsgi.ini pytest.ini tox.ini mypy.ini nuget.config web.config app.config directory.build.props directory.build.targets directory.packages.props packages.config launchsettings.json
next.config.* nuxt.config.* svelte.config.* astro.config.* tailwind.config.* postcss.config.* prettier.config.* nodemon.json ecosystem.config.* .yarnrc .yarnrc.yml
gitlab-ci.yml .travis.yml bitbucket-pipelines.yml cloudbuild.yaml appveyor.yml azure-pipelines.yml .github/actions/action.yml .circleci/config.yml .devcontainer/devcontainer.json
.env .env.* .nvmrc .node-version .python-version .tool-versions .java-version .pypirc .bashrc .zshrc .profile .gitconfig .npmrc .yarnrc .babelrc .browserslistrc .swcrc .postcssrc .stylelintrc .lintstagedrc .releaserc .watchmanconfig .flowconfig .buckconfig .coveragerc .flake8 .pylintrc .isort.cfg .pydistutils.cfg .dockerignore .containerignore .helmignore .terraformrc .editorconfig
` .trim().split(/\s+/)));

/** True for a source-code file of the codebase, by its extension or well-known name. Everything else is a library, model, add-on or data file. */
export function isCodebaseFile(path: string): boolean {
  const name = (path.split(/[\\/]/).pop() ?? "").toLowerCase();
  if (CODEBASE_NAMES.has(name) || [...CODEBASE_NAMES].some((pattern) => pattern.includes("*") && globNameMatch(name, pattern))) return true;
  if ([...CODEBASE_COMPOUND_SUFFIXES].some((suffix) => name.endsWith(suffix))) return true;
  const dot = name.lastIndexOf(".");
  return dot > 0 && CODEBASE_EXTENSIONS.has(name.slice(dot));
}

/** True for an allowlisted path or an extensionless regular file starting with a `#!` shebang. */
export function isCodebaseEntry(root: string, rel: string): boolean {
  if (isCodebaseFile(rel)) return true;
  const name = rel.split(/[\\/]/).pop() ?? "";
  if (!name || name.includes(".")) return false;
  try {
    const abs = join(root, rel);
    const st = lstatSync(abs);
    if (!st.isFile() || st.size < 2) return false;
    const fd = openSync(abs, "r");
    try {
      const buf = Buffer.allocUnsafe(2);
      return readSync(fd, buf, 0, 2, 0) === 2 && buf[0] === 0x23 && buf[1] === 0x21;
    } finally {
      closeSync(fd);
    }
  } catch {
    return false;
  }
}

function globNameMatch(name: string, pattern: string): boolean {
  const escaped = pattern.split("*").map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".*");
  return new RegExp(`^${escaped}$`, "i").test(name);
}

/** Throws only for a source-code file over the limit; any other file passes whatever its size. */
export function enforceCodebaseFileLimit(limits: Limits, path: string, actual: number, where: string, name: LimitName = "maxFileBytes"): void {
  if (isCodebaseFile(path)) enforceLimit(limits, name, actual, where);
}

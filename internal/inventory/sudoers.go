package inventory

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Bounds of what one sudoers configuration may pull in.
const (
	maxIncludeDepth = 10
	maxSudoersFiles = 200
	maxAliasDepth   = 5
)

// SudoUser is the account a sudoers rule is matched against.
type SudoUser struct {
	Name, UID string
	// Groups are the names of the account's groups, the primary one included.
	Groups []string
	// GroupIDs maps the IDs of those groups to their names.
	GroupIDs map[string]string
}

type sudoRule struct {
	users []string
	hosts string
	specs []commandSpec
}

type commandSpec struct {
	runas   string
	noPass  bool
	command string
}

// Sudoers is what sudoers files grant.
type Sudoers struct {
	rules []sudoRule
	// noAuth are the user lists of "Defaults !authenticate": sudo asks them for no password.
	noAuth       [][]string
	userAliases  map[string][]string
	cmndAliases  map[string][]string
	runasAliases map[string][]string
	files        int
}

var (
	aliasName   = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	aroundComma = regexp.MustCompile(`\s*,\s*`)
	commandTag  = regexp.MustCompile(`^([A-Z_]+):\s*`)
)

// LoadSudoers reads a sudoers file and what it includes. A machine without one has no rules; a
// file that exists and cannot be read is an error.
func LoadSudoers(files ConfigFiles, file string) (*Sudoers, error) {
	sudoers := &Sudoers{
		userAliases: map[string][]string{}, cmndAliases: map[string][]string{}, runasAliases: map[string][]string{},
	}
	if _, err := files.Read(file); errors.Is(err, fs.ErrNotExist) {
		return sudoers, nil
	}
	if err := sudoers.load(files, file, 0); err != nil {
		return nil, err
	}
	return sudoers, nil
}

func (s *Sudoers) load(files ConfigFiles, file string, depth int) error {
	if depth > maxIncludeDepth || s.files >= maxSudoersFiles {
		return fmt.Errorf("sudoers includes too much at %s", file)
	}
	s.files++
	content, err := files.Read(file)
	if err != nil {
		return err
	}
	for _, line := range logicalLines(string(content)) {
		if err := s.line(files, file, strings.TrimSpace(line), depth); err != nil {
			return err
		}
	}
	return nil
}

// logicalLines joins the lines that end with a backslash.
func logicalLines(content string) []string {
	var out []string
	var joined strings.Builder
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimRight(line, "\r")
		if (len(line)-len(strings.TrimRight(line, `\`)))%2 == 1 {
			joined.WriteString(line[:len(line)-1])
			continue
		}
		joined.WriteString(line)
		out = append(out, joined.String())
		joined.Reset()
	}
	if joined.Len() > 0 {
		out = append(out, joined.String())
	}
	return out
}

// stripComment cuts a line at its comment; "#1000" is a user ID, not one.
func stripComment(line string) string {
	quoted := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '"':
			quoted = !quoted
		case '#':
			if !quoted && (i+1 >= len(line) || line[i+1] < '0' || line[i+1] > '9') {
				return strings.TrimSpace(line[:i])
			}
		}
	}
	return line
}

// splitTop splits at separators that are not quoted, escaped or inside parentheses.
func splitTop(text string, separator byte) []string {
	var parts []string
	quoted, depth, start := false, 0, 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\\':
			i++
		case '"':
			quoted = !quoted
		case '(':
			depth++
		case ')':
			depth--
		case separator:
			if !quoted && depth <= 0 {
				parts = append(parts, text[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, text[start:])
}

func (s *Sudoers) line(files ConfigFiles, file, line string, depth int) error {
	for _, directive := range []string{"#includedir ", "@includedir ", "#include ", "@include "} {
		if rest, ok := strings.CutPrefix(line, directive); ok {
			target := strings.Trim(strings.TrimSpace(rest), `"`)
			return s.include(files, file, target, strings.HasSuffix(directive, "dir "), depth)
		}
	}
	if line = stripComment(line); line == "" {
		return nil
	}
	word, rest, _ := strings.Cut(strings.ReplaceAll(line, "\t", " "), " ")
	switch {
	case strings.HasPrefix(word, "Defaults"):
		s.defaults(word, rest)
	case word == "User_Alias":
		addAliases(s.userAliases, rest)
	case word == "Cmnd_Alias" || word == "Cmd_Alias":
		addAliases(s.cmndAliases, rest)
	case word == "Runas_Alias":
		addAliases(s.runasAliases, rest)
	case word == "Host_Alias":
	default:
		s.userSpec(line)
	}
	return nil
}

func (s *Sudoers) include(files ConfigFiles, from, target string, directory bool, depth int) error {
	if !path.IsAbs(target) {
		target = path.Join(path.Dir(from), target)
	}
	if strings.Contains(target, "%") {
		return fmt.Errorf("sudoers includes a per-host path: %s", target)
	}
	if !directory {
		return s.load(files, target, depth+1)
	}
	names, err := files.List(target)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	slices.Sort(names)
	for _, name := range names {
		// sudo skips these (backups and package leftovers).
		if strings.Contains(name, ".") || strings.HasSuffix(name, "~") {
			continue
		}
		if err := s.load(files, path.Join(target, name), depth+1); err != nil {
			return err
		}
	}
	return nil
}

func (s *Sudoers) defaults(word, rest string) {
	if !strings.Contains(word+" "+rest, "!authenticate") {
		return
	}
	users := []string{"ALL"}
	if list, ok := strings.CutPrefix(word, "Defaults:"); ok {
		users = splitList(list)
	}
	s.noAuth = append(s.noAuth, users)
}

func splitList(list string) []string {
	var out []string
	for _, item := range splitTop(list, ',') {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// addAliases reads "NAME = a, b : OTHER = c".
func addAliases(aliases map[string][]string, rest string) {
	var definitions []string
	for _, part := range splitTop(rest, ':') {
		// A ":" inside a definition (a digest) is not the start of the next one.
		if !strings.Contains(part, "=") && len(definitions) > 0 {
			definitions[len(definitions)-1] += ":" + part
			continue
		}
		definitions = append(definitions, part)
	}
	for _, definition := range definitions {
		if name, members, ok := strings.Cut(definition, "="); ok {
			aliases[strings.TrimSpace(name)] = splitList(members)
		}
	}
}

// userSpec reads "users hosts = (runas) TAG: command, command".
func (s *Sudoers) userSpec(line string) {
	parts := splitTop(line, '=')
	if len(parts) < 2 {
		return
	}
	left := aroundComma.ReplaceAllString(strings.TrimSpace(parts[0]), ",")
	fields := strings.Fields(strings.ReplaceAll(left, `\ `, "\x00"))
	if len(fields) < 2 {
		return
	}
	for i := range fields {
		fields[i] = strings.ReplaceAll(fields[i], "\x00", " ")
	}
	rule := sudoRule{users: splitList(fields[0]), hosts: strings.Join(fields[1:], " ")}
	// Tags and the runas list carry over to the commands after them.
	runas, noPass := "root", false
	for _, item := range splitTop(strings.Join(parts[1:], "="), ',') {
		item = strings.TrimSpace(item)
		if rest, ok := strings.CutPrefix(item, "("); ok {
			if list, after, found := strings.Cut(rest, ")"); found {
				runas, item = strings.TrimSpace(list), strings.TrimSpace(after)
			}
		}
		for {
			tag := commandTag.FindStringSubmatch(item)
			if tag == nil {
				break
			}
			switch tag[1] {
			case "NOPASSWD":
				noPass = true
			case "PASSWD":
				noPass = false
			}
			item = item[len(tag[0]):]
		}
		if item != "" {
			rule.specs = append(rule.specs, commandSpec{runas: runas, noPass: noPass, command: item})
		}
	}
	if len(rule.specs) > 0 {
		s.rules = append(s.rules, rule)
	}
}

func expand(aliases map[string][]string, item string, depth int) []string {
	members, ok := aliases[item]
	if !ok || !aliasName.MatchString(item) || depth >= maxAliasDepth {
		return []string{item}
	}
	var out []string
	for _, member := range members {
		out = append(out, expand(aliases, member, depth+1)...)
	}
	return out
}

// matches tells whether a user list names the account; via is the group it does so through, and
// empty when the account is named itself (or everybody is).
func (s *Sudoers) matches(list []string, user SudoUser, depth int) (matched bool, via string) {
	for _, item := range list {
		negated := strings.HasPrefix(item, "!")
		item = strings.Trim(strings.TrimPrefix(item, "!"), `"`)
		var found bool
		var through string
		if members, ok := s.userAliases[item]; ok && depth < maxAliasDepth {
			found, through = s.matches(members, user, depth+1)
		} else if gid, ok := strings.CutPrefix(item, "%#"); ok {
			through, found = user.GroupIDs[gid]
		} else if group, ok := strings.CutPrefix(item, "%"); ok {
			group = strings.ReplaceAll(strings.TrimPrefix(group, ":"), `\ `, " ")
			found, through = slices.Contains(user.Groups, group), group
		} else if uid, ok := strings.CutPrefix(item, "#"); ok {
			found = uid == user.UID
		} else {
			found = item == "ALL" || item == user.Name
		}
		// The last entry that names the account decides.
		if found {
			matched, via = !negated, through
		}
	}
	if !matched {
		via = ""
	}
	return matched, via
}

// runsAsRoot reports whether a runas list lets the command run as root.
func (s *Sudoers) runsAsRoot(runas string) bool {
	users, _, _ := strings.Cut(runas, ":")
	for _, item := range splitList(users) {
		for _, name := range expand(s.runasAliases, item, 0) {
			if name == "ALL" || name == "root" || name == "#0" {
				return true
			}
		}
	}
	return false
}

// For lists what sudo grants the account. full: it can run every command as root.
func (s *Sudoers) For(user SudoUser) (privileges []string, full bool) {
	privileges = []string{}
	for _, rule := range s.rules {
		matched, via := s.matches(rule.users, user, 0)
		if !matched {
			continue
		}
		type key struct {
			runas  string
			noPass bool
		}
		var order []key
		commands := map[key][]string{}
		for _, spec := range rule.specs {
			group := key{spec.runas, spec.noPass}
			if _, seen := commands[group]; !seen {
				order = append(order, group)
			}
			for _, command := range expand(s.cmndAliases, spec.command, 0) {
				commands[group] = append(commands[group], command)
				if command == "ALL" && s.runsAsRoot(spec.runas) {
					full = true
				}
			}
		}
		prefix := "sudo: "
		if rule.hosts != "ALL" {
			prefix = "sudo on " + rule.hosts + ": "
		}
		for _, group := range order {
			text := prefix + "(" + group.runas + ") "
			if group.noPass {
				text += "NOPASSWD: "
			}
			privileges = append(privileges, Via(text+strings.Join(commands[group], ", "), via))
		}
	}
	if len(privileges) > 0 {
		for _, list := range s.noAuth {
			if matched, via := s.matches(list, user, 0); matched {
				privileges = append(privileges, Via("sudo: no password required (Defaults)", via))
			}
		}
	}
	return privileges, full
}

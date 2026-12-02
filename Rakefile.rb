abort "prepend 'bundle exec'" unless ENV.include? "BUNDLE_GEMFILE"
task(:default){ sh "rake -T" }

require "nakicommon/refinements"
using Nakicommon::RefinementArray

desc "example: rake services'[vasya@192.168.1.111 -i my-mac-to-windows-key]'"
task :services do |_, args|
  require_relative "lib/windows_cleaner/ssh"
  windows = WindowsCleaner::SSH.new args.extras.assert_one
  state = windows.services_state
  puts state.report_short
  puts state.report_long
end

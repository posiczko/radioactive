require "bundler/gem_helper"

namespace :gem do
  Bundler::GemHelper.install_tasks

  # Run every check before a release is tagged or published. Hooked onto
  # guard_clean because prerequisites added to `release` itself would run
  # last, after the gem has been pushed.
  task "release:guard_clean" => "rake:default"
end

module WindowsCleaner
  class SSH

    def initialize ssh_arg
      @ssh_arg = ssh_arg
      unless "C:\\WINDOWS\\system32\\cmd.exe\r\n" == (comspec = execute "echo %COMSPEC%")
        fail "default shell isn't CMD but #{comspec.inspect}"
      end
    end
    private def log str
    end

    require "nakicommon/rake"
    include ::Nakicommon::Rake
    private def execute cmd
      cmd = ["ssh", *@ssh_arg.split, cmd]
      log "[SSH] #{cmd}\n"
      self.sh_output_popen3(*cmd)[0]
    end
    require "base64"
    PSError = ::Class.new RuntimeError
    def execute_powershell cmd
      time = ::Time.now
      cmd_to_execute = "powershell -NoProfile -EncodedCommand \"#{
        # (c) Qwen
        (
          ::Base64.strict_encode64 <<~PS.encode ::Encoding::UTF_16LE
            $ProgressPreference = 'SilentlyContinue'
            $ErrorActionPreference = 'Stop'
            try {
              #{cmd}
            } catch {
              [Console]::Error.WriteLine($_.FullyQualifiedErrorId)
              [Console]::Error.WriteLine($_.Exception.GetType().FullName)
              [Console]::Error.WriteLine($_.Exception.Message)
              exit 1
            }
          PS
        ).tap do |base64_cmd|
          ::File.open("ps.log.txt", "a") do |file|
            file.puts base64_cmd
          end
        end
      }\""
      execute(cmd_to_execute).strip.tap do
        log "[PS] took #{::Time.now - time}sec"
      end
    end

    require_relative "services"
    def services_state
      Services.new self
    end

  end
end

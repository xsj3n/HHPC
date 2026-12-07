module HHPC.Error.ParsingError where
import Data.ByteString.Lazy 
import Data.Binary.Get (ByteOffset)


data ParsingError 
  = ParsingError String 
 
eitherParse
  :: Either (ByteString, ByteOffset, String) (ByteString, ByteOffset, a)
  -> Either ParsingError a
eitherParse r = case r of
    Left  (_, _, e) -> Left $ ParsingError e
    Right (_, _, a) -> Right $ a 
